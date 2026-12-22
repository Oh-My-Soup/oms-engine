//! `SqliteSessionStore` — Fenced transactional SQLite WAL implementation of
//! `oms_sdk::SessionStore` and extended runtime storage APIs (RFC-0001 §2.1, §4.4 Slot 4).

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

use async_trait::async_trait;
use oms_contracts::{
    BlobRef, BranchId, CanonicalMessage, ContentDigest, Continuation, ContractError, DeliveryState,
    EffectId, EffectLifecycleState, EngineId, ExecutionContextScope, IdempotencyKey,
    InjectionReceipt, JournalEntry, LeaseEpoch, RetentionRecord, RetentionStatus, SessionHeader,
    SessionId, StorageFence,
};
use oms_sdk::{SdkError, SessionStore};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    jsonl_migration::collect_message_blob_refs,
    schema::{
        MoveState, UNSCOPED_BLOB_SCOPE, blob_ref_for_digest, configure_pragmas, context_blob_scope,
        delivery_state_to_db, i64_to_u64, initialize_schema, lifecycle_state_to_db, now_unix_ms,
        retention_status_to_db, session_blob_scope, sha256_hex_from_blob_ref, sqlite_err,
        u64_to_i64, validate_delivery_transition, verify_digest_and_blob_ref,
    },
};

/// Stored injection receipt metadata including deletion-override erasure status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredInjectionReceipt {
    pub receipt: InjectionReceipt,
    pub erased: bool,
    pub erased_at_unix_ms: Option<u64>,
}

/// Durable monotonic high-water ID counters stored on `sessions` (Astra `H9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIdCounters {
    pub next_run_id: u64,
    pub next_attempt_id: u64,
    pub next_batch_id: u64,
    pub next_trajectory_seq: u64,
}

impl Default for SessionIdCounters {
    fn default() -> Self {
        Self {
            next_run_id: 1,
            next_attempt_id: 1,
            next_batch_id: 1,
            next_trajectory_seq: 1,
        }
    }
}

/// Atomic multi-message exchange, journal, targeted receipt adoption, retention outbox,
/// continuation, and ID-counter commit bundle (Astra `C1`, `C2`, `H12`, `H13`).
#[derive(Debug, Clone)]
pub struct GroupedExchangeCommit {
    pub fence: StorageFence,
    pub terminal_journal_entries: Vec<JournalEntry>,
    pub canonical_messages: Vec<CanonicalMessage>,
    pub adopted_injection_ids: Vec<String>,
    pub retention_records: Vec<RetentionRecord>,
    pub continuation_update: Option<Option<Continuation>>,
    pub id_counters: Option<SessionIdCounters>,
}

/// Parent fork lineage metadata recorded on a session created via
/// [`SqliteSessionStore::fork_session`] (Astra `H22`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionForkLineage {
    pub parent_session_id: SessionId,
    pub from_branch_id: BranchId,
    pub label: Option<String>,
}

/// Paginated session summary returned by [`SqliteSessionStore::list_sessions`] (Astra `L2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionListItem {
    pub session_id: SessionId,
    pub active_branch_id: BranchId,
    pub revision: u64,
    pub lease_epoch: LeaseEpoch,
    pub move_state: String,
    pub message_count: u64,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

/// SQLite WAL fenced transactional session, journal, transcript, outbox, receipt, and blob store.
///
/// Cloning `SqliteSessionStore` shares the same underlying guarded SQLite connection handle.
#[derive(Clone)]
pub struct SqliteSessionStore {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for SqliteSessionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteSessionStore").finish_non_exhaustive()
    }
}

pub(crate) fn prepare_private_sqlite_path(path: &Path) -> Result<(), SdkError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(SdkError::CapabilityDenied(format!(
                "refusing to open symlinked SQLite database `{}`",
                path.display()
            )));
        }
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let existed = match std::fs::symlink_metadata(parent) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(SdkError::CapabilityDenied(format!(
                            "refusing SQLite database inside symlinked directory `{}`",
                            parent.display()
                        )));
                    }
                    true
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        SdkError::Internal(format!(
                            "failed to create parent directory `{}`: {err}",
                            parent.display()
                        ))
                    })?;
                    false
                }
                Err(error) => {
                    return Err(SdkError::Internal(format!(
                        "failed to stat parent directory `{}`: {error}",
                        parent.display()
                    )));
                }
            };

            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let canon = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                let is_shared_dir =
                    matches!(canon.to_str(), Some("/" | "/tmp" | "/var/tmp" | "/dev/shm"))
                        || std::env::var_os("HOME")
                            .is_some_and(|home| Path::new(&home) == canon.as_path());

                let owned_by_self = std::fs::metadata("/proc/self")
                    .ok()
                    .zip(std::fs::metadata(parent).ok())
                    .is_some_and(|(self_meta, dir_meta)| self_meta.uid() == dir_meta.uid());

                if (!existed || owned_by_self) && !is_shared_dir {
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                        .map_err(|error| {
                            SdkError::Internal(format!(
                                "failed to set 0o700 on SQLite parent directory `{}`: {error}",
                                parent.display()
                            ))
                        })?;
                }
            }
        }
    }

    create_private_sqlite_file(path)
}

/// Held while [`create_private_sqlite_file`] has a database file open. Closing any descriptor of a
/// file drops all POSIX locks that the process holds on it, including those of a SQLite connection
/// that another thread opened in the meantime.
static CREATE_LOCK: Mutex<()> = Mutex::new(());

/// Create a missing database file with mode `0o600` before SQLite opens it. SQLite itself would
/// create it with the umask permissions, and another user could open it before the later chmod.
fn create_private_sqlite_file(path: &Path) -> Result<(), SdkError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let _guard = CREATE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    // Close the file here, before the guard is released.
    let created = options.open(path).map(drop);
    match created {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(SdkError::Internal(format!(
            "failed to create SQLite database `{}`: {error}",
            path.display()
        ))),
    }
}

pub(crate) fn harden_sqlite_db_files(path: &Path) -> Result<(), SdkError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
            |error| {
                SdkError::Internal(format!(
                    "failed to set 0o600 on SQLite database `{}`: {error}",
                    path.display()
                ))
            },
        )?;
        // Best-effort restrict WAL/SHM sidecar files if SQLite created them.
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = Path::new(&sidecar);
            if let Ok(meta) = std::fs::symlink_metadata(sidecar_path) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best effort: SQLite may remove a sidecar between the stat and the chmod"
                    )]
                    let _ = std::fs::set_permissions(
                        sidecar_path,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

impl SqliteSessionStore {
    /// Open (or create) a durable file-backed SQLite WAL session store.
    ///
    /// Enforces `0o700` on private parent directories, `0o600` on the database file,
    /// and `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SdkError> {
        let path = path.as_ref();
        prepare_private_sqlite_path(path)?;

        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite_err)?;

        configure_pragmas(&conn, true)?;
        initialize_schema(&conn)?;
        harden_sqlite_db_files(path)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Open an isolated in-memory SQLite session store for tests and ephemeral sessions.
    pub fn open_in_memory() -> Result<Self, SdkError> {
        let conn = Connection::open_in_memory().map_err(sqlite_err)?;
        configure_pragmas(&conn, false)?;
        initialize_schema(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub(crate) fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, SdkError> {
        self.conn
            .lock()
            .map_err(|_| SdkError::Internal("sqlite connection mutex poisoned".to_owned()))
    }

    /// Create a new session with an initial active write lease.
    ///
    /// Fails with [`SdkError::FenceConflict`] if `header.session_id` already exists.
    pub fn create_session(
        &self,
        mut header: SessionHeader,
        initial_writer_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<SessionHeader, SdkError> {
        if lease_epoch.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "lease_epoch",
            )));
        }

        header.lease_holder = initial_writer_id;
        header.lease_epoch = lease_epoch;

        let session_id_i64 = u64_to_i64(header.session_id.as_u64(), "session_id")?;
        let revision_i64 = u64_to_i64(header.revision, "revision")?;
        let lease_holder_i64 = u64_to_i64(initial_writer_id.as_u64(), "lease_holder")?;
        let lease_epoch_i64 = u64_to_i64(lease_epoch.as_u64(), "lease_epoch")?;
        let header_json = serde_json::to_string(&header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        if exists.is_some() {
            return Err(SdkError::FenceConflict(format!(
                "session {} already exists",
                header.session_id
            )));
        }

        tx.execute(
            "INSERT INTO sessions
                (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid, move_state)
             VALUES (?1, ?2, NULL, ?3, ?4, ?5, 1, 'Active')",
            params![
                session_id_i64,
                header_json,
                revision_i64,
                lease_holder_i64,
                lease_epoch_i64
            ],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(header)
    }

    /// Atomically replace the active session write lease, immediately invalidating any prior writer.
    ///
    /// Enforces strictly increasing `new_lease_epoch > current_lease_epoch` and `move_state == Active`.
    pub fn replace_lease(
        &self,
        session_id: SessionId,
        new_writer_id: EngineId,
        new_lease_epoch: LeaseEpoch,
    ) -> Result<SessionHeader, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let new_writer_i64 = u64_to_i64(new_writer_id.as_u64(), "lease_holder")?;
        let new_epoch_i64 = u64_to_i64(new_lease_epoch.as_u64(), "lease_epoch")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let row: Option<(String, i64, i64, String)> = tx
            .query_row(
                "SELECT header_json, revision, lease_epoch, move_state
                 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (header_json, revision_i64, current_epoch_i64, move_state_str) =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;

        let move_state = MoveState::from_db_str(&move_state_str)?;
        if !move_state.permits_mutation() {
            return Err(SdkError::FenceConflict(format!(
                "cannot replace lease for session {session_id}: move_state is {}",
                move_state.as_str()
            )));
        }

        let current_epoch = i64_to_u64(current_epoch_i64, "lease_epoch")?;
        if new_lease_epoch.as_u64() <= current_epoch {
            return Err(SdkError::StaleEpoch(format!(
                "replace_lease requires strictly greater lease_epoch: requested {}, current {}",
                new_lease_epoch.as_u64(),
                current_epoch
            )));
        }

        let mut header: SessionHeader = serde_json::from_str(&header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
        header.lease_holder = new_writer_id;
        header.lease_epoch = new_lease_epoch;
        header.revision = i64_to_u64(revision_i64, "revision")?;
        header.updated_at_unix_ms = now_unix_ms();

        let updated_json = serde_json::to_string(&header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;

        let changed = tx
            .execute(
                "UPDATE sessions
                 SET header_json = ?1, lease_holder = ?2, lease_epoch = ?3, lease_valid = 1
                 WHERE session_id = ?4 AND lease_epoch = ?5 AND move_state = 'Active'",
                params![
                    updated_json,
                    new_writer_i64,
                    new_epoch_i64,
                    session_id_i64,
                    current_epoch_i64
                ],
            )
            .map_err(sqlite_err)?;

        if changed != 1 {
            return Err(SdkError::FenceConflict(format!(
                "concurrent lease modification on session {session_id}"
            )));
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(header)
    }

    /// Explicitly mark a session's current lease invalid (`lease_valid = 0`), blocking all writes
    /// until [`Self::replace_lease`] establishes a new epoch.
    pub fn invalidate_lease(&self, session_id: SessionId) -> Result<(), SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let changed = tx
            .execute(
                "UPDATE sessions SET lease_valid = 0 WHERE session_id = ?1",
                params![session_id_i64],
            )
            .map_err(sqlite_err)?;

        if changed == 0 {
            return Err(SdkError::NotFound(format!(
                "session {session_id} not found"
            )));
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Transition session `move_state` between `Active` and `Frozen` under an atomic fenced CAS.
    ///
    /// When `frozen = true`, subsequent fenced mutations are rejected with
    /// [`SdkError::FenceConflict`] until unfrozen (`frozen = false`).
    pub fn set_move_state(
        &self,
        session_id: SessionId,
        fence: &StorageFence,
        frozen: bool,
    ) -> Result<u64, SdkError> {
        if fence.session_id != session_id {
            return Err(SdkError::InvalidArgument(format!(
                "fence session_id {} does not match target session_id {}",
                fence.session_id, session_id
            )));
        }

        let target_state = if frozen {
            MoveState::Frozen
        } else {
            MoveState::Active
        };

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, false)?;
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        tx.execute(
            "UPDATE sessions SET move_state = ?1 WHERE session_id = ?2",
            params![target_state.as_str(), session_id_i64],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }

    /// Read the current [`MoveState`] for a session.
    pub fn move_state(&self, session_id: SessionId) -> Result<MoveState, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let state_str: Option<String> = conn
            .query_row(
                "SELECT move_state FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        match state_str {
            Some(stored) => MoveState::from_db_str(&stored),
            None => Err(SdkError::NotFound(format!(
                "session {session_id} not found"
            ))),
        }
    }

    /// Fenced mutation updating the human-readable session title.
    pub fn update_title(
        &self,
        fence: &StorageFence,
        title: impl Into<String>,
    ) -> Result<u64, SdkError> {
        let title = title.into();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;
        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        tx.execute(
            "UPDATE sessions SET title = ?1 WHERE session_id = ?2",
            params![title, session_id_i64],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }

    /// Read the current optional title of a session.
    pub fn get_title(&self, session_id: SessionId) -> Result<Option<String>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<Option<String>> = conn
            .query_row(
                "SELECT title FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))
    }

    /// Persist a scoped immutable content blob after verifying `SHA-256(bytes) == digest`.
    ///
    /// Blobs stored under `session_scope` are readable ONLY when an identical `authorized_scope`
    /// is presented to [`Self::load_blob_scoped`]; content digests are NEVER ambient read permission.
    pub fn store_blob_scoped(
        &self,
        session_scope: &str,
        digest: &ContentDigest,
        bytes: &[u8],
    ) -> Result<BlobRef, SdkError> {
        if session_scope.is_empty() {
            return Err(SdkError::InvalidArgument(
                "session_scope must not be empty".to_owned(),
            ));
        }

        let (blob_ref, sha256_hex) = verify_digest_and_blob_ref(digest, bytes)?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        persist_verified_blob_tx(&tx, &blob_ref, session_scope, bytes, &sha256_hex)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(blob_ref)
    }

    /// Load an immutable blob ONLY if `authorized_scope` is authorized for `blob_ref`,
    /// re-verifying its SHA-256 digest on read.
    pub fn load_blob_scoped(
        &self,
        blob_ref: &BlobRef,
        authorized_scope: &str,
    ) -> Result<Vec<u8>, SdkError> {
        if authorized_scope.is_empty() {
            return Err(SdkError::InvalidArgument(
                "authorized_scope must not be empty".to_owned(),
            ));
        }

        let conn = self.lock_conn()?;
        load_blob_scoped_conn(&conn, blob_ref, authorized_scope)
    }

    /// Atomically persist & verify a frozen rendered contribution blob AND commit its
    /// `DeliveryState::Frozen` [`InjectionReceipt`] under fenced CAS prior to `MayHaveDispatched`.
    pub fn store_frozen_receipt(
        &self,
        fence: &StorageFence,
        receipt: &InjectionReceipt,
        content_bytes: &[u8],
    ) -> Result<u64, SdkError> {
        self.store_frozen_receipt_for_effect(fence, receipt, content_bytes, None)
    }

    /// Variant of [`Self::store_frozen_receipt`] that optionally binds the receipt to a specific
    /// `provider_effect_id` (Astra `C2`, `H12`).
    pub fn store_frozen_receipt_for_effect(
        &self,
        fence: &StorageFence,
        receipt: &InjectionReceipt,
        content_bytes: &[u8],
        provider_effect_id: Option<EffectId>,
    ) -> Result<u64, SdkError> {
        if receipt.delivery_state != DeliveryState::Frozen {
            return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
                format!(
                    "store_frozen_receipt requires DeliveryState::Frozen, got {:?}",
                    receipt.delivery_state
                ),
            )));
        }
        receipt.validate_delivery_invariants()?;

        let (expected_blob_ref, sha256_hex) =
            verify_digest_and_blob_ref(&receipt.rendered_content_digest, content_bytes)?;
        if receipt.rendered_content_ref != expected_blob_ref {
            return Err(SdkError::InvalidArgument(format!(
                "receipt rendered_content_ref `{}` does not match canonical digest ref `{}`",
                receipt.rendered_content_ref, expected_blob_ref
            )));
        }

        let scope = session_blob_scope(fence.session_id);
        let receipt_json = serde_json::to_string(receipt).map_err(|error| {
            SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
        })?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        // RFC-0001 §4.4 Slot 4: persist blob -> verify digest -> commit referencing entry.
        persist_verified_blob_tx(&tx, &expected_blob_ref, &scope, content_bytes, &sha256_hex)?;
        verify_blob_persisted_tx(&tx, &expected_blob_ref, &sha256_hex)?;

        insert_injection_receipt_for_effect_tx(
            &tx,
            fence.session_id,
            fence.branch_id,
            receipt,
            &receipt_json,
            provider_effect_id,
        )?;

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }

    /// Record an [`InjectionReceipt`] whose content blob has already been persisted and verified.
    ///
    /// Enforces fenced CAS, delivery-state invariants (`delivered_at` rules), and pre-persisted
    /// blob digest verification.
    pub fn record_injection_receipt(
        &self,
        fence: &StorageFence,
        receipt: &InjectionReceipt,
    ) -> Result<u64, SdkError> {
        self.record_injection_receipt_for_effect(fence, receipt, None)
    }

    /// Variant of [`Self::record_injection_receipt`] that optionally records the associated
    /// `provider_effect_id` on `injection_receipts` (Astra `C2`, `H12`).
    pub fn record_injection_receipt_for_effect(
        &self,
        fence: &StorageFence,
        receipt: &InjectionReceipt,
        provider_effect_id: Option<EffectId>,
    ) -> Result<u64, SdkError> {
        receipt.validate_delivery_invariants()?;

        let receipt_json = serde_json::to_string(receipt).map_err(|error| {
            SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
        })?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        // Enforce RFC-0001 §4.4 Slot 4: referenced blob must already exist with matching digest.
        verify_blob_persisted_tx(
            &tx,
            &receipt.rendered_content_ref,
            receipt.rendered_content_digest.as_hex(),
        )?;

        insert_injection_receipt_for_effect_tx(
            &tx,
            fence.session_id,
            fence.branch_id,
            receipt,
            &receipt_json,
            provider_effect_id,
        )?;

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }

    /// Transition an existing [`InjectionReceipt`] along the legal RFC-0001 §2.2 rule 6 lifecycle
    /// under an atomic fenced CAS:
    /// `Frozen -> Submitted -> { Acknowledged -> CanonicallyAdopted | NotDelivered | DeliveryUnknown }`.
    ///
    /// Rejects illegal state transitions and rejects non-null `delivered_at_unix_ms` on
    /// `Frozen`, `Submitted`, `NotDelivered`, or `DeliveryUnknown`.
    pub fn transition_injection_receipt(
        &self,
        fence: &StorageFence,
        injection_id: &str,
        new_state: DeliveryState,
        delivered_at_unix_ms: Option<u64>,
    ) -> Result<(u64, InjectionReceipt), SdkError> {
        self.transition_injection_receipt_for_effect(
            fence,
            injection_id,
            new_state,
            delivered_at_unix_ms,
            None,
        )
    }

    /// Variant of [`Self::transition_injection_receipt`] that optionally records or updates
    /// `provider_effect_id` on the receipt row in the same atomic transaction (Astra `C2`, `H12`).
    pub fn transition_injection_receipt_for_effect(
        &self,
        fence: &StorageFence,
        injection_id: &str,
        new_state: DeliveryState,
        delivered_at_unix_ms: Option<u64>,
        provider_effect_id: Option<EffectId>,
    ) -> Result<(u64, InjectionReceipt), SdkError> {
        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
        let effect_id_i64 = match provider_effect_id {
            Some(eid) => Some(u64_to_i64(eid.as_u64(), "provider_effect_id")?),
            None => None,
        };

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        let row: Option<String> = tx
            .query_row(
                "SELECT receipt_json FROM injection_receipts
                 WHERE injection_id = ?1 AND session_id = ?2 AND branch_id = ?3",
                params![injection_id, session_id_i64, branch_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        let current_json = row.ok_or_else(|| {
            SdkError::NotFound(format!(
                "injection receipt `{injection_id}` not found for session {} branch {}",
                fence.session_id, fence.branch_id
            ))
        })?;

        let mut receipt: InjectionReceipt = serde_json::from_str(&current_json)
            .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;

        validate_delivery_transition(receipt.delivery_state, new_state)?;

        let effective_delivered_at = match (receipt.delivery_state, new_state, delivered_at_unix_ms)
        {
            (DeliveryState::Acknowledged, DeliveryState::CanonicallyAdopted, None) => {
                receipt.delivered_at_unix_ms
            }
            (_, _, ts) => ts,
        };

        receipt.delivery_state = new_state;
        receipt.delivered_at_unix_ms = effective_delivered_at;
        receipt.validate_delivery_invariants()?;

        let updated_json = serde_json::to_string(&receipt).map_err(|error| {
            SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
        })?;
        let delivered_at_i64 = match receipt.delivered_at_unix_ms {
            Some(ts) => Some(u64_to_i64(ts, "delivered_at_unix_ms")?),
            None => None,
        };

        tx.execute(
            "UPDATE injection_receipts
             SET receipt_json = ?1,
                 delivery_state = ?2,
                 delivered_at = ?3,
                 provider_effect_id = COALESCE(?4, provider_effect_id)
             WHERE injection_id = ?5 AND session_id = ?6 AND branch_id = ?7",
            params![
                updated_json,
                delivery_state_to_db(new_state),
                delivered_at_i64,
                effect_id_i64,
                injection_id,
                session_id_i64,
                branch_id_i64
            ],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok((new_rev, receipt))
    }

    /// Load all [`InjectionReceipt`]s bound to `(session_id, provider_effect_id)`,
    /// ordered deterministically by `(ordering_key, injection_id)`.
    pub fn load_receipts_for_effect(
        &self,
        session_id: SessionId,
        provider_effect_id: EffectId,
    ) -> Result<Vec<InjectionReceipt>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let effect_id_i64 = u64_to_i64(provider_effect_id.as_u64(), "provider_effect_id")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT receipt_json
                 FROM injection_receipts
                 WHERE session_id = ?1 AND provider_effect_id = ?2
                 ORDER BY ordering_key ASC, injection_id ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id_i64, effect_id_i64], |row| {
                row.get::<_, String>(0)
            })
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let receipt: InjectionReceipt = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            out.push(receipt);
        }
        Ok(out)
    }

    /// Load a single [`InjectionReceipt`] by ID.
    pub fn load_injection_receipt(
        &self,
        injection_id: &str,
    ) -> Result<Option<InjectionReceipt>, SdkError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT receipt_json FROM injection_receipts WHERE injection_id = ?1",
                params![injection_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        match json {
            Some(j) => serde_json::from_str(&j)
                .map(Some)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}"))),
            None => Ok(None),
        }
    }

    /// Load all `CanonicallyAdopted` [`InjectionReceipt`]s for `(session_id, branch_id)`,
    /// ordered deterministically by `(ordering_key, injection_id)`.
    pub fn load_adopted_receipts(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<InjectionReceipt>, SdkError> {
        let records = self.load_adopted_receipt_records(session_id, branch_id)?;
        Ok(records.into_iter().map(|record| record.receipt).collect())
    }

    /// Load all `CanonicallyAdopted` receipts along with their deletion-override erasure metadata.
    pub fn load_adopted_receipt_records(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<StoredInjectionReceipt>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;

        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT receipt_json, erased, erased_at
                 FROM injection_receipts
                 WHERE session_id = ?1
                   AND branch_id = ?2
                   AND delivery_state = 'CanonicallyAdopted'
                 ORDER BY ordering_key ASC, injection_id ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![session_id_i64, branch_id_i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (json, erased_int, erased_at_opt) = row.map_err(sqlite_err)?;
            let receipt: InjectionReceipt = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            let erased_at_unix_ms = match erased_at_opt {
                Some(ts) => Some(i64_to_u64(ts, "erased_at")?),
                None => None,
            };
            out.push(StoredInjectionReceipt {
                receipt,
                erased: erased_int != 0,
                erased_at_unix_ms,
            });
        }
        Ok(out)
    }

    /// Load the frozen rendered content bytes for an [`InjectionReceipt`], enforcing session scope,
    /// erasure status, and SHA-256 digest verification.
    pub fn load_receipt_content(
        &self,
        injection_id: &str,
        session_id: SessionId,
    ) -> Result<Vec<u8>, SdkError> {
        let conn = self.lock_conn()?;
        let row: Option<(i64, String, i64)> = conn
            .query_row(
                "SELECT session_id, receipt_json, erased
                 FROM injection_receipts
                 WHERE injection_id = ?1",
                params![injection_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (owner_session_i64, receipt_json, erased) = row.ok_or_else(|| {
            SdkError::NotFound(format!("injection receipt `{injection_id}` not found"))
        })?;

        let owner_session = SessionId::new(i64_to_u64(owner_session_i64, "session_id")?);
        if owner_session != session_id {
            return Err(SdkError::CapabilityDenied(format!(
                "session {session_id} is not authorized to read receipt `{injection_id}` belonging to session {owner_session}"
            )));
        }

        if erased != 0 {
            return Err(SdkError::NotFound(format!(
                "content for injection receipt `{injection_id}` was erased by deletion override"
            )));
        }

        let receipt: InjectionReceipt = serde_json::from_str(&receipt_json)
            .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;

        let scope = session_blob_scope(session_id);
        let bytes = load_blob_scoped_conn(&conn, &receipt.rendered_content_ref, &scope)?;
        verify_digest_and_blob_ref(&receipt.rendered_content_digest, &bytes)?;
        Ok(bytes)
    }

    /// Erase a receipt's retained content bytes and revoke its session blob scope for
    /// user-requested deletion override (RFC-0001 §4.4 Slot 2).
    pub fn erase_receipt_content(&self, injection_id: &str) -> Result<(), SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        erase_receipt_content_tx(&tx, injection_id, now_unix_ms())?;

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Erase all injection receipts matching `visibility_scope` and purge unreferenced blobs.
    ///
    /// Returns the list of erased `injection_id`s in deterministic order.
    pub fn erase_receipts_for_scope(
        &self,
        scope: &ExecutionContextScope,
    ) -> Result<Vec<String>, SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let mut matching_ids = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT injection_id, receipt_json FROM injection_receipts
                     WHERE erased = 0
                     ORDER BY ordering_key ASC, injection_id ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (id, json) = row.map_err(sqlite_err)?;
                let receipt: InjectionReceipt = serde_json::from_str(&json).map_err(|error| {
                    SdkError::Internal(format!("corrupt receipt_json: {error}"))
                })?;
                if &receipt.visibility_scope == scope {
                    matching_ids.push(id);
                }
            }
        }

        let ts = now_unix_ms();
        for id in &matching_ids {
            erase_receipt_content_tx(&tx, id, ts)?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(matching_ids)
    }

    /// Crash-recovery query returning every journaled effect that crossed `MayHaveDispatched`
    /// (`DispatchCommitted` or `Dispatched`) without a subsequent terminal outcome
    /// (`Completed`, `Failed`, `Denied`, `Cancelled`, `OutcomeUnknown`, or `Recorded`).
    ///
    /// Used on startup to conservatively reconcile pending effects to `OutcomeUnknown`
    /// with zero blind re-execution (RFC-0001 §2.2, Scenario 4).
    pub fn load_pending_dispatches(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<JournalEntry>, SdkError> {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        enum EffectKey {
            Effect(u64),
            LogicalCall(u64),
            Row(i64),
        }

        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT seq, entry_json FROM execution_journal
                 WHERE session_id = ?1
                 ORDER BY seq ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![session_id_i64], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(sqlite_err)?;

        let mut resolved_effects: HashSet<u64> = HashSet::new();
        let mut resolved_calls: HashSet<u64> = HashSet::new();
        let mut latest_by_key: HashMap<EffectKey, (i64, JournalEntry)> = HashMap::new();

        for row in rows {
            let (seq, json) = row.map_err(sqlite_err)?;
            let entry: JournalEntry = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;

            if is_terminal_lifecycle_state(entry.state) {
                if let Some(eid) = entry.effect_id {
                    resolved_effects.insert(eid.as_u64());
                }
                if let Some(lcid) = entry.logical_call_id {
                    resolved_calls.insert(lcid.as_u64());
                }
            }

            let key = if let Some(eid) = entry.effect_id {
                EffectKey::Effect(eid.as_u64())
            } else if let Some(lcid) = entry.logical_call_id {
                EffectKey::LogicalCall(lcid.as_u64())
            } else {
                EffectKey::Row(seq)
            };

            latest_by_key
                .entry(key)
                .and_modify(|(_, existing)| *existing = entry.clone())
                .or_insert((seq, entry));
        }

        let mut pending: Vec<(i64, JournalEntry)> = latest_by_key
            .into_values()
            .filter(|(_, entry)| {
                matches!(
                    entry.state,
                    EffectLifecycleState::DispatchCommitted | EffectLifecycleState::Dispatched
                ) && !entry
                    .effect_id
                    .is_some_and(|eid| resolved_effects.contains(&eid.as_u64()))
                    && !entry
                        .logical_call_id
                        .is_some_and(|lcid| resolved_calls.contains(&lcid.as_u64()))
            })
            .collect();

        pending.sort_by_key(|(first_seq, _)| *first_seq);
        Ok(pending.into_iter().map(|(_, entry)| entry).collect())
    }

    /// Crash-recovery query returning completed provider response journal entries
    /// (`logical_call_id IS NULL`, `effect_id IS NOT NULL`, `state == Completed`) that have NOT
    /// yet been canonically adopted by a subsequent `Recorded` (or terminal error) journal entry
    /// (Astra `C2`).
    ///
    /// Allows `SessionCoordinator::recover_session` to reconstruct and adopt completed-but-unadopted
    /// provider turns without re-invoking the provider.
    pub fn load_pending_provider_outcomes(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<JournalEntry>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT seq, entry_json FROM execution_journal
                 WHERE session_id = ?1
                 ORDER BY seq ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![session_id_i64], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(sqlite_err)?;

        let mut completed_provider: Vec<(i64, u64, JournalEntry)> = Vec::new();
        let mut adopted_effects: HashSet<u64> = HashSet::new();
        let mut adopted_turns: HashSet<u64> = HashSet::new();

        for row in rows {
            let (seq, json) = row.map_err(sqlite_err)?;
            let entry: JournalEntry = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;

            let kind = entry
                .payload_json
                .get("kind")
                .and_then(serde_json::Value::as_str);

            match entry.state {
                EffectLifecycleState::Completed
                    if entry.logical_call_id.is_none()
                        && entry.effect_id.is_some()
                        && matches!(
                            kind,
                            Some(
                                "provider_response_received"
                                    | "ProviderResponseReceived"
                                    | "provider_turn_completed"
                                    | "provider_outcome"
                            ) | None
                        ) =>
                {
                    if let Some(eid) = entry.effect_id {
                        completed_provider.push((seq, eid.as_u64(), entry));
                    }
                }
                EffectLifecycleState::Recorded => {
                    if let Some(eid) = entry.effect_id {
                        adopted_effects.insert(eid.as_u64());
                    }
                    if let Some(peid) = entry
                        .payload_json
                        .get("provider_effect_id")
                        .and_then(serde_json::Value::as_u64)
                    {
                        adopted_effects.insert(peid);
                    }
                    if matches!(
                        kind,
                        Some(
                            "assistant_turn_recorded"
                                | "assistant_tool_call_turn_recorded"
                                | "grouped_exchange_recorded"
                                | "provider_outcome_adopted"
                        )
                    ) {
                        adopted_turns.insert(entry.turn_id.as_u64());
                    }
                }
                EffectLifecycleState::Failed
                | EffectLifecycleState::Denied
                | EffectLifecycleState::Cancelled
                | EffectLifecycleState::OutcomeUnknown => {
                    if let Some(eid) = entry.effect_id {
                        adopted_effects.insert(eid.as_u64());
                    }
                }
                _ => {}
            }
        }

        let mut pending: Vec<(i64, JournalEntry)> = completed_provider
            .into_iter()
            .filter(|(_, eid, entry)| {
                !adopted_effects.contains(eid) && !adopted_turns.contains(&entry.turn_id.as_u64())
            })
            .map(|(seq, _, entry)| (seq, entry))
            .collect();

        pending.sort_by_key(|(seq, _)| *seq);
        Ok(pending.into_iter().map(|(_, entry)| entry).collect())
    }

    /// Load durable monotonic high-water ID counters for `session_id` (Astra `H9`).
    ///
    /// For legacy databases where the counter columns defaulted to `1`, conservatively takes
    /// `max(stored, derived_max_from_journal + 1)` so IDs never regress after recovery.
    pub fn load_session_id_counters(
        &self,
        session_id: SessionId,
    ) -> Result<SessionIdCounters, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let row: Option<(i64, i64, i64, i64)> = conn
            .query_row(
                "SELECT next_run_id, next_attempt_id, next_batch_id, next_trajectory_seq
                 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (stored_run, stored_attempt, stored_batch, stored_traj) =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;

        let mut max_run: u64 = 0;
        let mut max_attempt: u64 = 0;
        let mut max_batch: u64 = 0;
        let mut max_traj: u64 = 0;

        {
            let mut stmt = conn
                .prepare(
                    "SELECT entry_json FROM execution_journal
                     WHERE session_id = ?1
                     ORDER BY seq ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![session_id_i64], |columns| {
                    columns.get::<_, String>(0)
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let json = row.map_err(sqlite_err)?;
                let entry: JournalEntry = serde_json::from_str(&json)
                    .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;
                if let Some(value) = entry
                    .payload_json
                    .get("run_id")
                    .and_then(serde_json::Value::as_u64)
                {
                    max_run = max_run.max(value);
                }
                if let Some(value) = entry
                    .payload_json
                    .get("attempt_id")
                    .and_then(serde_json::Value::as_u64)
                {
                    max_attempt = max_attempt.max(value);
                }
                if let Some(value) = entry
                    .payload_json
                    .get("batch_id")
                    .and_then(serde_json::Value::as_u64)
                {
                    max_batch = max_batch.max(value);
                }
                if let Some(value) = entry
                    .payload_json
                    .get("trajectory_seq")
                    .or_else(|| entry.payload_json.get("trajectory_event_id"))
                    .and_then(serde_json::Value::as_u64)
                {
                    max_traj = max_traj.max(value);
                }
            }
        }

        let derived_run = max_run
            .checked_add(1)
            .ok_or(SdkError::Contract(ContractError::IdOverflow("next_run_id")))?;
        let derived_attempt =
            max_attempt
                .checked_add(1)
                .ok_or(SdkError::Contract(ContractError::IdOverflow(
                    "next_attempt_id",
                )))?;
        let derived_batch =
            max_batch
                .checked_add(1)
                .ok_or(SdkError::Contract(ContractError::IdOverflow(
                    "next_batch_id",
                )))?;
        let derived_traj =
            max_traj
                .checked_add(1)
                .ok_or(SdkError::Contract(ContractError::IdOverflow(
                    "next_trajectory_seq",
                )))?;

        Ok(SessionIdCounters {
            next_run_id: i64_to_u64(stored_run, "next_run_id")?
                .max(derived_run)
                .max(1),
            next_attempt_id: i64_to_u64(stored_attempt, "next_attempt_id")?
                .max(derived_attempt)
                .max(1),
            next_batch_id: i64_to_u64(stored_batch, "next_batch_id")?
                .max(derived_batch)
                .max(1),
            next_trajectory_seq: i64_to_u64(stored_traj, "next_trajectory_seq")?
                .max(derived_traj)
                .max(1),
        })
    }

    /// Monotonically advance persistent session ID counters inside `BEGIN IMMEDIATE` after
    /// validating `fence` (`lease_valid`, `lease_holder`, `lease_epoch`, `expected_rev`, `Active`
    /// move state), without modifying `sessions.revision` (Astra `H9`).
    pub fn advance_session_id_counters(
        &self,
        session_id: SessionId,
        fence: &StorageFence,
        counters: SessionIdCounters,
    ) -> Result<(), SdkError> {
        if fence.session_id != session_id {
            return Err(SdkError::InvalidArgument(format!(
                "fence session_id {} does not match target session_id {}",
                fence.session_id, session_id
            )));
        }
        validate_id_counters(counters)?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        validate_fence_readonly_tx(&tx, fence)?;
        advance_id_counters_tx(&tx, session_id, counters)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Read the optional persisted provider [`Continuation`] for `session_id` (Astra `C1`/`C2`).
    pub fn load_continuation(
        &self,
        session_id: SessionId,
    ) -> Result<Option<Continuation>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<Option<String>> = conn
            .query_row(
                "SELECT continuation_json FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        let opt_json =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
        match opt_json {
            Some(json) => serde_json::from_str(&json)
                .map(Some)
                .map_err(|error| SdkError::Internal(format!("corrupt continuation_json: {error}"))),
            None => Ok(None),
        }
    }

    /// Atomically commit a grouped exchange — multiple terminal journal entries, multiple
    /// canonical messages (each serialized once with its scoped content-addressed blob persisted
    /// in the same transaction), targeted adoption of ONLY `adopted_injection_ids`, verified
    /// retention outbox records, optional continuation update, and monotonic ID counters — inside
    /// a single `BEGIN IMMEDIATE` transaction (Astra `C1`, `C2`, `H12`, `H13`).
    pub fn commit_grouped_exchange_atomic(
        &self,
        mut commit: GroupedExchangeCommit,
    ) -> Result<u64, SdkError> {
        let fence = commit.fence.clone();

        for entry in &commit.terminal_journal_entries {
            if entry.session_id != fence.session_id || entry.branch_id != fence.branch_id {
                return Err(SdkError::InvalidArgument(format!(
                    "journal entry ({}, {}) does not match storage fence ({}, {})",
                    entry.session_id, entry.branch_id, fence.session_id, fence.branch_id
                )));
            }
        }

        let mut seen_entry_ids: HashSet<u64> =
            HashSet::with_capacity(commit.canonical_messages.len());
        for message in &commit.canonical_messages {
            if message.entry_id == 0 {
                return Err(SdkError::InvalidArgument(
                    "canonical message entry_id must be >= 1".to_owned(),
                ));
            }
            if !seen_entry_ids.insert(message.entry_id) {
                return Err(SdkError::InvalidArgument(format!(
                    "duplicate canonical message entry_id {} in grouped commit",
                    message.entry_id
                )));
            }
            if let Some(parent_id) = message.parent_entry_id {
                if parent_id >= message.entry_id {
                    return Err(SdkError::InvalidArgument(format!(
                        "canonical transcript acyclicity violated: parent_entry_id ({parent_id}) must be < entry_id ({})",
                        message.entry_id
                    )));
                }
            }
            for receipt in &message.injection_receipts {
                receipt.validate_delivery_invariants()?;
                if !matches!(
                    receipt.delivery_state,
                    DeliveryState::Acknowledged | DeliveryState::CanonicallyAdopted
                ) {
                    return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
                        format!(
                            "cannot canonically adopt injection receipt `{}` in state {:?}; requires Acknowledged",
                            receipt.injection_id, receipt.delivery_state
                        ),
                    )));
                }
            }
        }

        for record in &commit.retention_records {
            if record.session_id != fence.session_id {
                return Err(SdkError::InvalidArgument(format!(
                    "retention record `{}` session_id {} does not match fence {}",
                    record.idempotency_key, record.session_id, fence.session_id
                )));
            }
            if record.status == RetentionStatus::BackendAcknowledged
                && record.acknowledged_at_unix_ms.is_none()
            {
                return Err(SdkError::InvalidArgument(format!(
                    "retention record `{}` is BackendAcknowledged without acknowledged_at_unix_ms",
                    record.idempotency_key
                )));
            }
        }

        if let Some(counters) = commit.id_counters {
            validate_id_counters(counters)?;
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        // 1. Validate StorageFence & bump sessions.revision atomically.
        let new_rev = check_and_bump_fence_tx(&tx, &fence, true)?;

        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
        let sess_scope = session_blob_scope(fence.session_id);
        let ctx_scope = load_session_context_scope_tx(&tx, session_id_i64)?;

        // 2. Promote ONLY the exact `adopted_injection_ids` (NEVER blanket-promoting other branch receipts!).
        let mut seen_adopted: HashSet<String> =
            HashSet::with_capacity(commit.adopted_injection_ids.len());
        for inj_id in &commit.adopted_injection_ids {
            if !seen_adopted.insert(inj_id.clone()) {
                continue;
            }
            promote_single_receipt_by_id_tx(&tx, session_id_i64, branch_id_i64, inj_id)?;
        }

        // 3. Insert ALL terminal journal entries.
        for entry in commit.terminal_journal_entries {
            insert_journal_entry_tx(&tx, entry)?;
        }

        // 4. For EVERY canonical message: promote any explicitly attached inline receipts,
        //    serialize the message ONCE, persist its scoped content-addressed blob matching
        //    `blob:sha256:<sha256(bytes)>`, and insert into `canonical_transcript`.
        for message in &mut commit.canonical_messages {
            for receipt in &mut message.injection_receipts {
                promote_inline_receipt_tx(&tx, fence.session_id, fence.branch_id, receipt)?;
            }

            let message_json = serde_json::to_string(message).map_err(|error| {
                SdkError::Internal(format!("failed to serialize CanonicalMessage: {error}"))
            })?;
            let msg_bytes = message_json.as_bytes();
            let msg_digest = ContentDigest::sha256_of(msg_bytes);
            let msg_blob_ref = blob_ref_for_digest(&msg_digest)?;
            persist_verified_blob_tx(
                &tx,
                &msg_blob_ref,
                &sess_scope,
                msg_bytes,
                msg_digest.as_hex(),
            )?;
            verify_blob_persisted_tx(&tx, &msg_blob_ref, msg_digest.as_hex())?;

            insert_canonical_message_tx(
                &tx,
                fence.session_id,
                fence.branch_id,
                message,
                &message_json,
            )?;
        }

        // 5. Verify EVERY retention record's `payload_ref` matches a persisted & authorized blob,
        //    then insert idempotently into `retention_outbox`.
        for record in commit.retention_records {
            if record.status != RetentionStatus::Deleted {
                verify_retention_blob_authorized_tx(
                    &tx,
                    &record.payload_ref,
                    &sess_scope,
                    &ctx_scope,
                )?;
            }
            insert_retention_record_tx(&tx, &record)?;
        }

        // 6. Optional continuation update.
        if let Some(cont_opt) = commit.continuation_update {
            let cont_json = match cont_opt {
                Some(continuation) => {
                    Some(serde_json::to_string(&continuation).map_err(|error| {
                        SdkError::Internal(format!("failed to serialize Continuation: {error}"))
                    })?)
                }
                None => None,
            };
            tx.execute(
                "UPDATE sessions SET continuation_json = ?1 WHERE session_id = ?2",
                params![cont_json, session_id_i64],
            )
            .map_err(sqlite_err)?;
        }

        // 7. Optional monotonic ID counter update.
        if let Some(counters) = commit.id_counters {
            advance_id_counters_tx(&tx, fence.session_id, counters)?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }

    /// Fork an existing session/branch into a brand-new independent `new_session_id` inside a
    /// single `BEGIN IMMEDIATE` transaction (Astra `H22`).
    ///
    /// Copies canonical messages from `(parent_session_id, from_branch_id)` in order into
    /// `(new_session_id, BranchId::initial())`, authorizes all referenced scoped blobs for the
    /// child session, and copies `CanonicallyAdopted` injection receipts with fresh child-scoped
    /// `injection_id`s so `H10` PK collisions are impossible.
    pub fn fork_session(
        &self,
        parent_session_id: SessionId,
        from_branch_id: BranchId,
        new_session_id: SessionId,
        label: Option<&str>,
    ) -> Result<SessionHeader, SdkError> {
        if parent_session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "parent_session_id",
            )));
        }
        if from_branch_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "from_branch_id",
            )));
        }
        if new_session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "new_session_id",
            )));
        }

        let parent_sid_i64 = u64_to_i64(parent_session_id.as_u64(), "parent_session_id")?;
        let from_bid_i64 = u64_to_i64(from_branch_id.as_u64(), "from_branch_id")?;
        let new_sid_i64 = u64_to_i64(new_session_id.as_u64(), "new_session_id")?;
        let child_branch = BranchId::initial();
        let child_bid_i64 = u64_to_i64(child_branch.as_u64(), "branch_id")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        // 1. Verify parent_session_id exists.
        let parent_row: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT header_json, title FROM sessions WHERE session_id = ?1",
                params![parent_sid_i64],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sqlite_err)?;
        let (parent_header_json, parent_title) = parent_row.ok_or_else(|| {
            SdkError::NotFound(format!("parent session {parent_session_id} not found"))
        })?;
        let parent_header: SessionHeader = serde_json::from_str(&parent_header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;

        // 2. Verify from_branch_id exists on parent_session_id.
        let branch_exists = if parent_header.active_branch_id == from_branch_id {
            true
        } else {
            let ct_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM canonical_transcript WHERE session_id = ?1 AND branch_id = ?2",
                    params![parent_sid_i64, from_bid_i64],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            let ej_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM execution_journal WHERE session_id = ?1 AND branch_id = ?2",
                    params![parent_sid_i64, from_bid_i64],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            let ir_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM injection_receipts WHERE session_id = ?1 AND branch_id = ?2",
                    params![parent_sid_i64, from_bid_i64],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            ct_count > 0 || ej_count > 0 || ir_count > 0
        };
        if !branch_exists {
            return Err(SdkError::NotFound(format!(
                "branch {from_branch_id} not found in parent session {parent_session_id}"
            )));
        }

        // 3. Ensure new_session_id does not already exist.
        let child_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                params![new_sid_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if child_exists.is_some() {
            return Err(SdkError::FenceConflict(format!(
                "session {new_session_id} already exists"
            )));
        }

        // 4. Create independent child session header & row.
        let now = now_unix_ms();
        let child_context_scope = match &parent_header.context_scope {
            ExecutionContextScope::Session { .. } => ExecutionContextScope::Session {
                session_id: new_session_id,
                branch_id: child_branch,
            },
            other => other.clone(),
        };
        let child_header = SessionHeader {
            session_id: new_session_id,
            active_branch_id: child_branch,
            revision: 0,
            lease_holder: parent_header.lease_holder,
            lease_epoch: LeaseEpoch::initial(),
            context_scope: child_context_scope,
            schema_version: parent_header.schema_version.clone(),
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
        };
        let child_header_json = serde_json::to_string(&child_header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;
        let child_title = label.map(str::to_owned).or(parent_title);

        tx.execute(
            "INSERT INTO sessions
                (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid,
                 move_state, parent_session_id, fork_from_branch_id, fork_label)
             VALUES (?1, ?2, ?3, 0, ?4, 1, 1, 'Active', ?5, ?6, ?7)",
            params![
                new_sid_i64,
                child_header_json,
                child_title.as_deref(),
                u64_to_i64(child_header.lease_holder.as_u64(), "lease_holder")?,
                parent_sid_i64,
                from_bid_i64,
                label
            ],
        )
        .map_err(sqlite_err)?;

        let parent_sess_scope = session_blob_scope(parent_session_id);
        let parent_ctx_scope = context_blob_scope(&parent_header.context_scope);
        let child_sess_scope = session_blob_scope(new_session_id);

        // 5. Copy adopted contribution receipts with fresh child-scoped `injection_id`s & scoped blobs.
        let mut parent_receipts: Vec<(String, i64, Option<i64>)> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT receipt_json, erased, erased_at
                     FROM injection_receipts
                     WHERE session_id = ?1
                       AND branch_id = ?2
                       AND delivery_state = 'CanonicallyAdopted'
                     ORDER BY ordering_key ASC, injection_id ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![parent_sid_i64, from_bid_i64], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                parent_receipts.push(row.map_err(sqlite_err)?);
            }
        }

        let mut receipt_id_remap: HashMap<String, String> =
            HashMap::with_capacity(parent_receipts.len());

        for (json, erased_int, erased_at_opt) in parent_receipts {
            let mut receipt: InjectionReceipt = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            let old_id = receipt.injection_id.clone();
            let child_id =
                compute_forked_injection_id(new_session_id, child_branch, &old_id, &receipt);
            receipt_id_remap.insert(old_id, child_id.clone());

            receipt.injection_id = child_id;
            if matches!(
                &receipt.visibility_scope,
                ExecutionContextScope::Session { session_id, .. } if *session_id == parent_session_id
            ) {
                receipt.visibility_scope = ExecutionContextScope::Session {
                    session_id: new_session_id,
                    branch_id: child_branch,
                };
            }

            if erased_int == 0 {
                verify_blob_persisted_tx(
                    &tx,
                    &receipt.rendered_content_ref,
                    receipt.rendered_content_digest.as_hex(),
                )?;
                authorize_blob_for_child_tx(
                    &tx,
                    receipt.rendered_content_ref.as_str(),
                    &parent_sess_scope,
                    &parent_ctx_scope,
                    &child_sess_scope,
                )?;
            }

            let child_receipt_json = serde_json::to_string(&receipt).map_err(|error| {
                SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
            })?;
            insert_injection_receipt_for_effect_tx(
                &tx,
                new_session_id,
                child_branch,
                &receipt,
                &child_receipt_json,
                None,
            )?;
            if erased_int != 0 {
                tx.execute(
                    "UPDATE injection_receipts SET erased = 1, erased_at = ?1 WHERE injection_id = ?2",
                    params![erased_at_opt, receipt.injection_id],
                )
                .map_err(sqlite_err)?;
            }
        }

        // 6. Copy canonical messages in order and authorize their referenced scoped blobs for child.
        let mut parent_messages: Vec<(i64, Option<i64>, String, i64)> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT entry_id, parent_entry_id, message_json, created_at
                     FROM canonical_transcript
                     WHERE session_id = ?1 AND branch_id = ?2
                     ORDER BY entry_id ASC, seq ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![parent_sid_i64, from_bid_i64], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                parent_messages.push(row.map_err(sqlite_err)?);
            }
        }

        let mut referenced_blobs: BTreeSet<String> = BTreeSet::new();
        let mut entry_id_to_child_seq: HashMap<u64, i64> =
            HashMap::with_capacity(parent_messages.len());

        for (entry_id_i64, parent_entry_opt, msg_json, created_i64) in parent_messages {
            let mut msg: CanonicalMessage = serde_json::from_str(&msg_json)
                .map_err(|error| SdkError::Internal(format!("corrupt message_json: {error}")))?;

            collect_message_blob_refs(&msg, &mut referenced_blobs);

            for receipt in &mut msg.injection_receipts {
                if let Some(mapped) = receipt_id_remap.get(&receipt.injection_id) {
                    receipt.injection_id = mapped.clone();
                } else {
                    receipt.injection_id = compute_forked_injection_id(
                        new_session_id,
                        child_branch,
                        &receipt.injection_id,
                        receipt,
                    );
                }
                if matches!(
                    &receipt.visibility_scope,
                    ExecutionContextScope::Session { session_id, .. } if *session_id == parent_session_id
                ) {
                    receipt.visibility_scope = ExecutionContextScope::Session {
                        session_id: new_session_id,
                        branch_id: child_branch,
                    };
                }
            }

            let child_parent_seq = match msg.parent_entry_id {
                Some(pe) => entry_id_to_child_seq.get(&pe).copied(),
                None => None,
            };
            let child_msg_json = serde_json::to_string(&msg).map_err(|error| {
                SdkError::Internal(format!("failed to serialize CanonicalMessage: {error}"))
            })?;

            tx.execute(
                "INSERT INTO canonical_transcript
                    (session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    new_sid_i64,
                    child_bid_i64,
                    entry_id_i64,
                    child_parent_seq,
                    parent_entry_opt,
                    child_msg_json,
                    created_i64
                ],
            )
            .map_err(sqlite_err)?;
            entry_id_to_child_seq.insert(msg.entry_id, tx.last_insert_rowid());
        }

        for blob_ref_str in referenced_blobs {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM blobs WHERE blob_ref = ?1",
                    params![blob_ref_str],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;
            if exists.is_some() {
                authorize_blob_for_child_tx(
                    &tx,
                    &blob_ref_str,
                    &parent_sess_scope,
                    &parent_ctx_scope,
                    &child_sess_scope,
                )?;
            }
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(child_header)
    }

    /// Read the optional parent fork lineage metadata for `session_id` (Astra `H22`).
    pub fn load_session_fork_lineage(
        &self,
        session_id: SessionId,
    ) -> Result<Option<SessionForkLineage>, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<(Option<i64>, Option<i64>, Option<String>)> = conn
            .query_row(
                "SELECT parent_session_id, fork_from_branch_id, fork_label
                 FROM sessions WHERE session_id = ?1",
                params![sid_i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (parent_opt, branch_opt, label) =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;

        match (parent_opt, branch_opt) {
            (Some(parent), Some(branch)) => Ok(Some(SessionForkLineage {
                parent_session_id: SessionId::new(i64_to_u64(parent, "parent_session_id")?),
                from_branch_id: BranchId::new(i64_to_u64(branch, "fork_from_branch_id")?),
                label,
            })),
            _ => Ok(None),
        }
    }

    /// Paginated indexed listing of sessions ordered by `session_id ASC` with accurate
    /// aggregated canonical message counts (works for sparse IDs and IDs `> 10_000`) (Astra `L2`).
    pub fn list_sessions(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<SessionListItem>, SdkError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT
                     s.session_id,
                     s.header_json,
                     s.revision,
                     s.lease_epoch,
                     s.move_state,
                     COUNT(ct.seq) AS message_count
                 FROM sessions s
                 LEFT JOIN canonical_transcript ct
                     ON ct.session_id = s.session_id
                 GROUP BY s.session_id
                 ORDER BY s.session_id ASC
                 LIMIT ?1 OFFSET ?2",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![limit_i64, offset_i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (sid_i64, header_json, rev_i64, epoch_i64, move_state, msg_count_i64) =
                row.map_err(sqlite_err)?;
            let header: SessionHeader = serde_json::from_str(&header_json)
                .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
            out.push(SessionListItem {
                session_id: SessionId::new(i64_to_u64(sid_i64, "session_id")?),
                active_branch_id: header.active_branch_id,
                revision: i64_to_u64(rev_i64, "revision")?,
                lease_epoch: LeaseEpoch::new(i64_to_u64(epoch_i64, "lease_epoch")?),
                move_state,
                message_count: i64_to_u64(msg_count_i64, "message_count")?,
                created_at_unix_ms: header.created_at_unix_ms,
                updated_at_unix_ms: header.updated_at_unix_ms,
            });
        }

        Ok(out)
    }

    /// Load all unacknowledged (`Requested`) retention outbox records for `session_id`.
    pub fn load_pending_retention(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<RetentionRecord>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT record_json FROM retention_outbox
                 WHERE session_id = ?1 AND status = 'Requested'
                 ORDER BY created_at ASC, idempotency_key ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![session_id_i64], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let record: RetentionRecord = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt record_json: {error}")))?;
            out.push(record);
        }
        Ok(out)
    }

    /// Load all retention outbox records (any status) for `session_id`.
    pub fn load_all_retention(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<RetentionRecord>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT record_json FROM retention_outbox
                 WHERE session_id = ?1
                 ORDER BY created_at ASC, idempotency_key ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![session_id_i64], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let record: RetentionRecord = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt record_json: {error}")))?;
            out.push(record);
        }
        Ok(out)
    }

    /// Idempotently acknowledge a retention outbox record (`Requested -> Acknowledged`).
    ///
    /// Returns `Ok(true)` if transitioned now, `Ok(false)` if already `Acknowledged`,
    /// and [`SdkError::NotFound`] if the key does not exist.
    pub fn ack_retention(&self, idempotency_key: &IdempotencyKey) -> Result<bool, SdkError> {
        self.ack_retention_at(idempotency_key, now_unix_ms())
    }

    /// Deterministic-timestamp variant of [`Self::ack_retention`].
    ///
    /// Enforces Astra `H15`: runs inside `BEGIN IMMEDIATE` and fails closed with
    /// [`SdkError::FenceConflict`] whenever the session's `move_state` is not `Active`
    /// (e.g. `PreparingMove`, `MovedOut`, `Frozen`, `PreparedInbound`, `AbortedInbound`).
    pub fn ack_retention_at(
        &self,
        idempotency_key: &IdempotencyKey,
        acked_at_unix_ms: u64,
    ) -> Result<bool, SdkError> {
        let acked_at_i64 = u64_to_i64(acked_at_unix_ms, "acked_at_unix_ms")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let row: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT session_id, status, record_json FROM retention_outbox WHERE idempotency_key = ?1",
                params![idempotency_key.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (session_id_i64, status, record_json) = row.ok_or_else(|| {
            SdkError::NotFound(format!(
                "retention outbox record `{idempotency_key}` not found"
            ))
        })?;

        let move_state_str: String = tx
            .query_row(
                "SELECT move_state FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |columns| columns.get(0),
            )
            .optional()
            .map_err(sqlite_err)?
            .ok_or_else(|| {
                SdkError::NotFound(format!(
                    "session {session_id_i64} for retention record `{idempotency_key}` not found"
                ))
            })?;
        let move_state = MoveState::from_db_str(&move_state_str)?;
        if !move_state.permits_mutation() {
            return Err(SdkError::FenceConflict(format!(
                "cannot acknowledge retention while session move is in progress or moved out (session {session_id_i64}, move_state={})",
                move_state.as_str()
            )));
        }

        if status == "Acknowledged" {
            tx.commit().map_err(sqlite_err)?;
            return Ok(false);
        }
        if status == "Deleted" {
            return Err(SdkError::FenceConflict(format!(
                "retention outbox record `{idempotency_key}` was deleted"
            )));
        }

        let mut record: RetentionRecord = serde_json::from_str(&record_json)
            .map_err(|error| SdkError::Internal(format!("corrupt record_json: {error}")))?;
        record.status = RetentionStatus::BackendAcknowledged;
        record.acknowledged_at_unix_ms = Some(acked_at_unix_ms);
        let updated_json = serde_json::to_string(&record).map_err(|error| {
            SdkError::Internal(format!("failed to serialize RetentionRecord: {error}"))
        })?;

        let changed = tx
            .execute(
                "UPDATE retention_outbox
                 SET status = 'Acknowledged', acked_at = ?1, record_json = ?2
                 WHERE idempotency_key = ?3
                   AND status = 'Requested'
                   AND EXISTS (
                       SELECT 1 FROM sessions WHERE session_id = ?4 AND move_state = 'Active'
                   )",
                params![
                    acked_at_i64,
                    updated_json,
                    idempotency_key.as_str(),
                    session_id_i64
                ],
            )
            .map_err(sqlite_err)?;
        if changed != 1 {
            return Err(SdkError::FenceConflict(
                "cannot acknowledge retention while session move is in progress or moved out"
                    .to_owned(),
            ));
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(true)
    }

    // =========================================================================
    // Synchronous internal implementations shared by `SessionStore` async impl
    // =========================================================================

    fn load_header_sync(&self, session_id: SessionId) -> Result<Option<SessionHeader>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<String> = conn
            .query_row(
                "SELECT header_json FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        match row {
            Some(json) => serde_json::from_str(&json)
                .map(Some)
                .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}"))),
            None => Ok(None),
        }
    }

    fn upsert_header_sync(&self, header: &SessionHeader) -> Result<(), SdkError> {
        if header.lease_epoch.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "lease_epoch",
            )));
        }

        let session_id_i64 = u64_to_i64(header.session_id.as_u64(), "session_id")?;
        let revision_i64 = u64_to_i64(header.revision, "revision")?;
        let lease_holder_i64 = u64_to_i64(header.lease_holder.as_u64(), "lease_holder")?;
        let lease_epoch_i64 = u64_to_i64(header.lease_epoch.as_u64(), "lease_epoch")?;
        let header_json = serde_json::to_string(header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let existing: Option<(i64, i64, i64, i64, String)> = tx
            .query_row(
                "SELECT revision, lease_holder, lease_epoch, lease_valid, move_state
                 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(sqlite_err)?;

        match existing {
            None => {
                tx.execute(
                    "INSERT INTO sessions
                        (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid, move_state)
                     VALUES (?1, ?2, NULL, ?3, ?4, ?5, 1, 'Active')",
                    params![
                        session_id_i64,
                        header_json,
                        revision_i64,
                        lease_holder_i64,
                        lease_epoch_i64
                    ],
                )
                .map_err(sqlite_err)?;
            }
            Some((obs_rev, obs_holder, obs_epoch, lease_valid, move_state_str)) => {
                if lease_valid != 1 {
                    return Err(SdkError::StaleEpoch(format!(
                        "session {} lease is invalidated",
                        header.session_id
                    )));
                }
                if obs_holder != lease_holder_i64 || obs_epoch != lease_epoch_i64 {
                    return Err(SdkError::StaleEpoch(format!(
                        "upsert_header rejected for session {}: lease mismatch (holder={}, epoch={})",
                        header.session_id, obs_holder, obs_epoch
                    )));
                }
                let move_state = MoveState::from_db_str(&move_state_str)?;
                if !move_state.permits_mutation() {
                    return Err(SdkError::FenceConflict(format!(
                        "session {} move_state is {}",
                        header.session_id,
                        move_state.as_str()
                    )));
                }
                if revision_i64 < obs_rev {
                    return Err(SdkError::FenceConflict(format!(
                        "upsert_header stale revision for session {}: provided {}, observed {}",
                        header.session_id, revision_i64, obs_rev
                    )));
                }
                tx.execute(
                    "UPDATE sessions
                     SET header_json = ?1, revision = ?2
                     WHERE session_id = ?3
                       AND lease_holder = ?4
                       AND lease_epoch = ?5
                       AND lease_valid = 1
                       AND move_state = 'Active'",
                    params![
                        header_json,
                        revision_i64,
                        session_id_i64,
                        lease_holder_i64,
                        lease_epoch_i64
                    ],
                )
                .map_err(sqlite_err)?;
            }
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    fn load_transcript_sync(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<CanonicalMessage>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT message_json FROM canonical_transcript
                 WHERE session_id = ?1 AND branch_id = ?2
                 ORDER BY entry_id ASC, seq ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![session_id_i64, branch_id_i64], |row| {
                row.get::<_, String>(0)
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let msg: CanonicalMessage = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt message_json: {error}")))?;
            out.push(msg);
        }
        Ok(out)
    }

    fn load_journal_sync(&self, session_id: SessionId) -> Result<Vec<JournalEntry>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT entry_json FROM execution_journal
                 WHERE session_id = ?1
                 ORDER BY seq ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![session_id_i64], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let entry: JournalEntry = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;
            out.push(entry);
        }
        Ok(out)
    }

    fn append_journal_entry_sync(
        &self,
        fence: &StorageFence,
        entry: JournalEntry,
    ) -> Result<u64, SdkError> {
        if entry.session_id != fence.session_id || entry.branch_id != fence.branch_id {
            return Err(SdkError::InvalidArgument(format!(
                "journal entry ({}, {}) does not match storage fence ({}, {})",
                entry.session_id, entry.branch_id, fence.session_id, fence.branch_id
            )));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;
        insert_journal_entry_tx(&tx, entry)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }

    fn commit_exchange_atomic_sync(
        &self,
        fence: &StorageFence,
        mut message: CanonicalMessage,
        journal_entry: JournalEntry,
        retention_outbox: Vec<RetentionRecord>,
    ) -> Result<u64, SdkError> {
        if journal_entry.session_id != fence.session_id
            || journal_entry.branch_id != fence.branch_id
        {
            return Err(SdkError::InvalidArgument(format!(
                "journal entry ({}, {}) does not match storage fence ({}, {})",
                journal_entry.session_id,
                journal_entry.branch_id,
                fence.session_id,
                fence.branch_id
            )));
        }
        if message.entry_id == 0 {
            return Err(SdkError::InvalidArgument(
                "canonical message entry_id must be >= 1".to_owned(),
            ));
        }
        if let Some(parent_id) = message.parent_entry_id {
            if parent_id >= message.entry_id {
                return Err(SdkError::InvalidArgument(format!(
                    "canonical transcript acyclicity violated: parent_entry_id ({parent_id}) must be < entry_id ({})",
                    message.entry_id
                )));
            }
        }

        for receipt in &message.injection_receipts {
            receipt.validate_delivery_invariants()?;
            if !matches!(
                receipt.delivery_state,
                DeliveryState::Acknowledged | DeliveryState::CanonicallyAdopted
            ) {
                return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
                    format!(
                        "cannot canonically adopt injection receipt `{}` in state {:?}; requires Acknowledged",
                        receipt.injection_id, receipt.delivery_state
                    ),
                )));
            }
        }

        for record in &retention_outbox {
            if record.session_id != fence.session_id {
                return Err(SdkError::InvalidArgument(format!(
                    "retention record `{}` session_id {} does not match fence {}",
                    record.idempotency_key, record.session_id, fence.session_id
                )));
            }
            if record.status == RetentionStatus::BackendAcknowledged
                && record.acknowledged_at_unix_ms.is_none()
            {
                return Err(SdkError::InvalidArgument(format!(
                    "retention record `{}` is BackendAcknowledged without acknowledged_at_unix_ms",
                    record.idempotency_key
                )));
            }
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        // 1. Atomic fenced CAS check + revision bump.
        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
        let sess_scope = session_blob_scope(fence.session_id);
        let ctx_scope = load_session_context_scope_tx(&tx, session_id_i64)?;

        // 2. Validate & adopt explicitly referenced injection receipts on the message.
        //    When `message.injection_receipts` is non-empty, promote ONLY those specific receipt
        //    IDs (Astra `H12`). Keep fallback branch promotion ONLY when `injection_receipts` is
        //    empty for backwards compatibility with callers not yet on `commit_grouped_exchange_atomic`.
        let has_explicit_receipts = !message.injection_receipts.is_empty();
        for receipt in &mut message.injection_receipts {
            promote_inline_receipt_tx(&tx, fence.session_id, fence.branch_id, receipt)?;
        }

        // 3. Backwards-compatible adoption only when no explicit receipt list was supplied.
        if !has_explicit_receipts {
            adopt_acknowledged_receipts_tx(&tx, session_id_i64, branch_id_i64)?;
        }

        // 4. Serialize canonical message ONCE, persist its scoped blob when retention records are
        //    enqueued (Astra `H13`), and insert into `canonical_transcript`.
        let message_json = serde_json::to_string(&message).map_err(|error| {
            SdkError::Internal(format!("failed to serialize CanonicalMessage: {error}"))
        })?;

        if !retention_outbox.is_empty() {
            let msg_bytes = message_json.as_bytes();
            let msg_digest = ContentDigest::sha256_of(msg_bytes);
            let msg_blob_ref = blob_ref_for_digest(&msg_digest)?;
            persist_verified_blob_tx(
                &tx,
                &msg_blob_ref,
                &sess_scope,
                msg_bytes,
                msg_digest.as_hex(),
            )?;
            verify_blob_persisted_tx(&tx, &msg_blob_ref, msg_digest.as_hex())?;
        }

        insert_canonical_message_tx(
            &tx,
            fence.session_id,
            fence.branch_id,
            &message,
            &message_json,
        )?;

        // 5. Insert terminal journal entry into `execution_journal`.
        insert_journal_entry_tx(&tx, journal_entry)?;

        // 6. Verify referenced payload blobs and enqueue retention outbox records idempotently.
        for record in retention_outbox {
            if record.status != RetentionStatus::Deleted {
                verify_retention_blob_authorized_tx(
                    &tx,
                    &record.payload_ref,
                    &sess_scope,
                    &ctx_scope,
                )?;
            }
            insert_retention_record_tx(&tx, &record)?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }
}

#[async_trait]
impl SessionStore for SqliteSessionStore {
    async fn load_header(&self, session_id: SessionId) -> Result<Option<SessionHeader>, SdkError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.load_header_sync(session_id))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn upsert_header(&self, header: SessionHeader) -> Result<(), SdkError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.upsert_header_sync(&header))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn load_transcript(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<CanonicalMessage>, SdkError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.load_transcript_sync(session_id, branch_id))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn load_journal(&self, session_id: SessionId) -> Result<Vec<JournalEntry>, SdkError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.load_journal_sync(session_id))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn append_journal_entry(
        &self,
        fence: &StorageFence,
        entry: JournalEntry,
    ) -> Result<u64, SdkError> {
        let store = self.clone();
        let fence = fence.clone();
        tokio::task::spawn_blocking(move || store.append_journal_entry_sync(&fence, entry))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn commit_exchange_atomic(
        &self,
        fence: &StorageFence,
        message: CanonicalMessage,
        journal_entry: JournalEntry,
        retention_outbox: Vec<RetentionRecord>,
    ) -> Result<u64, SdkError> {
        let store = self.clone();
        let fence = fence.clone();
        tokio::task::spawn_blocking(move || {
            store.commit_exchange_atomic_sync(&fence, message, journal_entry, retention_outbox)
        })
        .await
        .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn store_blob(&self, digest: &ContentDigest, bytes: &[u8]) -> Result<BlobRef, SdkError> {
        let store = self.clone();
        let digest = digest.clone();
        let bytes = bytes.to_vec();
        tokio::task::spawn_blocking(move || {
            store.store_blob_scoped(UNSCOPED_BLOB_SCOPE, &digest, &bytes)
        })
        .await
        .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn load_blob(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        let store = self.clone();
        let blob_ref = blob_ref.clone();
        tokio::task::spawn_blocking(move || store.load_blob_scoped(&blob_ref, UNSCOPED_BLOB_SCOPE))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }
}

// ============================================================================
// Transactional Helpers
// ============================================================================

/// Atomic Fenced CAS inside an active `BEGIN IMMEDIATE` transaction (RFC-0001 §4.4 Slot 4).
///
/// Atomically checks:
/// `lease_valid == 1 && lease_holder == writer_id && lease_epoch == expected_lease_epoch
///  && (!require_active_move_state || move_state == 'Active') && revision == expected_rev`
/// and increments `revision` (checked non-wrapping).
fn check_and_bump_fence_tx(
    tx: &Transaction<'_>,
    fence: &StorageFence,
    require_active_move_state: bool,
) -> Result<u64, SdkError> {
    let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;

    let row: Option<(String, i64, i64, i64, i64, String)> = tx
        .query_row(
            "SELECT header_json, revision, lease_holder, lease_epoch, lease_valid, move_state
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let (header_json, rev_i64, holder_i64, epoch_i64, lease_valid, move_state_str) =
        row.ok_or_else(|| SdkError::NotFound(format!("session {} not found", fence.session_id)))?;

    let observed_rev = i64_to_u64(rev_i64, "revision")?;
    let observed_holder = EngineId::new(i64_to_u64(holder_i64, "lease_holder")?);
    let observed_epoch = LeaseEpoch::new(i64_to_u64(epoch_i64, "lease_epoch")?);
    let move_state = MoveState::from_db_str(&move_state_str)?;

    if !require_active_move_state && !matches!(move_state, MoveState::Active | MoveState::Frozen) {
        return Err(SdkError::FenceConflict(format!(
            "fence rejected for session {}: cannot toggle 2PC move_state `{}` via set_move_state",
            fence.session_id,
            move_state.as_str()
        )));
    }

    let effective_kernel_mode = if require_active_move_state {
        move_state.to_kernel_node_mode()
    } else {
        oms_move_kernel::NodeMoveMode::Active
    };

    let kernel_res = oms_move_kernel::validate_fenced_write_on_node(
        effective_kernel_mode,
        oms_move_kernel::SessionRev::new(observed_rev),
        oms_move_kernel::WriterId::new(observed_holder.as_u64()),
        oms_move_kernel::LeaseEpoch::new(observed_epoch.as_u64()),
        lease_valid == 1,
        oms_move_kernel::SessionRev::new(fence.expected_rev),
        oms_move_kernel::WriterId::new(fence.writer_id.as_u64()),
        oms_move_kernel::LeaseEpoch::new(fence.expected_lease_epoch.as_u64()),
    );

    // Check lease validity & epoch fencing FIRST so replaced-lease writers receive StaleEpoch,
    // while driving admission strictly through `oms_move_kernel::validate_fenced_write_on_node`.
    if lease_valid != 1 {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: lease is invalidated",
            fence.session_id
        )));
    }
    if observed_epoch != fence.expected_lease_epoch {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: stale lease_epoch (expected {}, active {})",
            fence.session_id,
            fence.expected_lease_epoch.as_u64(),
            observed_epoch.as_u64()
        )));
    }
    if observed_holder != fence.writer_id {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: lease_holder mismatch (writer {}, active holder {})",
            fence.session_id, fence.writer_id, observed_holder
        )));
    }

    let new_rev = match kernel_res {
        Ok(next_rev) => next_rev.as_u64(),
        Err(oms_move_kernel::MoveKernelError::SplitBrainBlocked) => {
            return Err(SdkError::FenceConflict(format!(
                "fence rejected for session {}: move_state is {}",
                fence.session_id,
                move_state.as_str()
            )));
        }
        Err(oms_move_kernel::MoveKernelError::RevisionMismatch) => {
            return Err(SdkError::FenceConflict(format!(
                "fence rejected for session {}: revision CAS mismatch (expected {}, observed {})",
                fence.session_id, fence.expected_rev, observed_rev
            )));
        }
        Err(oms_move_kernel::MoveKernelError::CounterOverflow) => {
            return Err(SdkError::Contract(ContractError::IdOverflow("revision")));
        }
        Err(other) => {
            return Err(SdkError::StaleEpoch(format!(
                "fence rejected for session {} by verified move kernel: {other:?}",
                fence.session_id
            )));
        }
    };
    let new_rev_i64 = u64_to_i64(new_rev, "revision")?;

    let mut header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    header.revision = new_rev;
    header.updated_at_unix_ms = now_unix_ms();
    let updated_header_json = serde_json::to_string(&header).map_err(|error| {
        SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
    })?;

    let updated = if require_active_move_state {
        tx.execute(
            "UPDATE sessions
             SET revision = ?1, header_json = ?2
             WHERE session_id = ?3
               AND revision = ?4
               AND lease_holder = ?5
               AND lease_epoch = ?6
               AND lease_valid = 1
               AND move_state = 'Active'",
            params![
                new_rev_i64,
                updated_header_json,
                session_id_i64,
                rev_i64,
                holder_i64,
                epoch_i64
            ],
        )
        .map_err(sqlite_err)?
    } else {
        tx.execute(
            "UPDATE sessions
             SET revision = ?1, header_json = ?2
             WHERE session_id = ?3
               AND revision = ?4
               AND lease_holder = ?5
               AND lease_epoch = ?6
               AND lease_valid = 1
               AND move_state IN ('Active', 'Frozen')",
            params![
                new_rev_i64,
                updated_header_json,
                session_id_i64,
                rev_i64,
                holder_i64,
                epoch_i64
            ],
        )
        .map_err(sqlite_err)?
    };

    if updated != 1 {
        return Err(SdkError::FenceConflict(format!(
            "atomic fence CAS update failed for session {}",
            fence.session_id
        )));
    }

    Ok(new_rev)
}

pub(crate) fn insert_journal_entry_tx(
    tx: &Transaction<'_>,
    mut entry: JournalEntry,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(entry.session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(entry.branch_id.as_u64(), "branch_id")?;

    let max_seq: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(journal_seq), 0) FROM execution_journal WHERE session_id = ?1",
            params![session_id_i64],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;

    let assigned_seq = if entry.journal_seq == 0 {
        let next = i64_to_u64(max_seq, "journal_seq")?
            .checked_add(1)
            .ok_or(SdkError::Contract(ContractError::IdOverflow("journal_seq")))?;
        entry.journal_seq = next;
        u64_to_i64(next, "journal_seq")?
    } else {
        let requested = u64_to_i64(entry.journal_seq, "journal_seq")?;
        if requested <= max_seq {
            return Err(SdkError::FenceConflict(format!(
                "journal_seq {} must be strictly greater than existing max {} for session {}",
                requested, max_seq, entry.session_id
            )));
        }
        requested
    };

    let effect_id_i64 = match entry.effect_id {
        Some(eid) => Some(u64_to_i64(eid.as_u64(), "effect_id")?),
        None => None,
    };
    let logical_call_id_i64 = match entry.logical_call_id {
        Some(lcid) => Some(u64_to_i64(lcid.as_u64(), "logical_call_id")?),
        None => None,
    };
    let created_at_i64 = u64_to_i64(entry.recorded_at_unix_ms, "recorded_at_unix_ms")?;
    let entry_json = serde_json::to_string(&entry).map_err(|error| {
        SdkError::Internal(format!("failed to serialize JournalEntry: {error}"))
    })?;

    tx.execute(
        "INSERT INTO execution_journal
            (session_id, branch_id, journal_seq, entry_json, effect_id, logical_call_id, lifecycle_state, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            session_id_i64,
            branch_id_i64,
            assigned_seq,
            entry_json,
            effect_id_i64,
            logical_call_id_i64,
            lifecycle_state_to_db(entry.state),
            created_at_i64
        ],
    )
    .map_err(sqlite_err)?;

    Ok(())
}

pub(crate) fn persist_verified_blob_tx(
    tx: &Transaction<'_>,
    blob_ref: &BlobRef,
    session_scope: &str,
    bytes: &[u8],
    sha256_hex: &str,
) -> Result<(), SdkError> {
    let existing: Option<(String, Vec<u8>)> = tx
        .query_row(
            "SELECT sha256_hex, bytes FROM blobs WHERE blob_ref = ?1",
            params![blob_ref.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    match existing {
        Some((stored_hex, stored_bytes)) => {
            if stored_hex != sha256_hex || stored_bytes != bytes {
                return Err(SdkError::Internal(format!(
                    "blob integrity collision detected for `{blob_ref}`"
                )));
            }
        }
        None => {
            tx.execute(
                "INSERT INTO blobs (blob_ref, session_scope, bytes, sha256_hex)
                 VALUES (?1, ?2, ?3, ?4)",
                params![blob_ref.as_str(), session_scope, bytes, sha256_hex],
            )
            .map_err(sqlite_err)?;
        }
    }

    tx.execute(
        "INSERT OR IGNORE INTO blob_scopes (blob_ref, session_scope) VALUES (?1, ?2)",
        params![blob_ref.as_str(), session_scope],
    )
    .map_err(sqlite_err)?;

    Ok(())
}

pub(crate) fn verify_blob_persisted_tx(
    tx: &Transaction<'_>,
    blob_ref: &BlobRef,
    expected_sha256_hex: &str,
) -> Result<(), SdkError> {
    let stored: Option<(String, Vec<u8>)> = tx
        .query_row(
            "SELECT sha256_hex, bytes FROM blobs WHERE blob_ref = ?1",
            params![blob_ref.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let (stored_hex, stored_bytes) = stored.ok_or_else(|| {
        SdkError::NotFound(format!(
            "referenced blob `{blob_ref}` must be persisted and verified before committing"
        ))
    })?;

    if stored_hex != expected_sha256_hex {
        return Err(SdkError::InvalidArgument(format!(
            "persisted blob `{blob_ref}` digest mismatch: expected {expected_sha256_hex}, stored {stored_hex}"
        )));
    }

    let expected_digest = ContentDigest::from_hex(expected_sha256_hex)?;
    verify_digest_and_blob_ref(&expected_digest, &stored_bytes)?;
    Ok(())
}

fn load_blob_scoped_conn(
    conn: &Connection,
    blob_ref: &BlobRef,
    authorized_scope: &str,
) -> Result<Vec<u8>, SdkError> {
    let row: Option<(Vec<u8>, String)> = conn
        .query_row(
            "SELECT bytes, sha256_hex FROM blobs WHERE blob_ref = ?1",
            params![blob_ref.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let (bytes, sha256_hex) =
        row.ok_or_else(|| SdkError::NotFound(format!("blob `{blob_ref}` not found")))?;

    let scope_authorized: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM blob_scopes WHERE blob_ref = ?1 AND session_scope = ?2",
            params![blob_ref.as_str(), authorized_scope],
            |columns| columns.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;

    if scope_authorized.is_none() {
        return Err(SdkError::CapabilityDenied(format!(
            "scope `{authorized_scope}` is not authorized to load blob `{blob_ref}`; digest is not ambient permission"
        )));
    }

    let digest = ContentDigest::from_hex(&sha256_hex)?;
    let (canonical_ref, _) = verify_digest_and_blob_ref(&digest, &bytes)?;
    if &canonical_ref != blob_ref {
        return Err(SdkError::Internal(format!(
            "stored blob `{blob_ref}` does not match canonical ref `{canonical_ref}`"
        )));
    }

    Ok(bytes)
}

pub(crate) fn insert_injection_receipt_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    branch_id: BranchId,
    receipt: &InjectionReceipt,
    receipt_json: &str,
) -> Result<(), SdkError> {
    insert_injection_receipt_for_effect_tx(tx, session_id, branch_id, receipt, receipt_json, None)
}

pub(crate) fn insert_injection_receipt_for_effect_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    branch_id: BranchId,
    receipt: &InjectionReceipt,
    receipt_json: &str,
    provider_effect_id: Option<EffectId>,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
    let delivered_at_i64 = match receipt.delivered_at_unix_ms {
        Some(ts) => Some(u64_to_i64(ts, "delivered_at_unix_ms")?),
        None => None,
    };
    let effect_id_i64 = match provider_effect_id {
        Some(eid) => Some(u64_to_i64(eid.as_u64(), "provider_effect_id")?),
        None => None,
    };

    tx.execute(
        "INSERT INTO injection_receipts
            (injection_id, session_id, branch_id, ordering_key, receipt_json, delivery_state, delivered_at, erased, erased_at, provider_effect_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, NULL, ?8)",
        params![
            receipt.injection_id,
            session_id_i64,
            branch_id_i64,
            receipt.ordering_key,
            receipt_json,
            delivery_state_to_db(receipt.delivery_state),
            delivered_at_i64,
            effect_id_i64
        ],
    )
    .map_err(|error| match &error {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            SdkError::FenceConflict(format!(
                "injection receipt `{}` constraint violation: {error}",
                receipt.injection_id
            ))
        }
        _ => sqlite_err(error),
    })?;

    Ok(())
}

fn validate_id_counters(counters: SessionIdCounters) -> Result<(), SdkError> {
    if counters.next_run_id == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "next_run_id",
        )));
    }
    if counters.next_attempt_id == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "next_attempt_id",
        )));
    }
    if counters.next_batch_id == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "next_batch_id",
        )));
    }
    if counters.next_trajectory_seq == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "next_trajectory_seq",
        )));
    }
    Ok(())
}

fn validate_fence_readonly_tx(tx: &Transaction<'_>, fence: &StorageFence) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
    let row: Option<(i64, i64, i64, i64, String)> = tx
        .query_row(
            "SELECT revision, lease_holder, lease_epoch, lease_valid, move_state
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let (rev_i64, holder_i64, epoch_i64, lease_valid, move_state_str) =
        row.ok_or_else(|| SdkError::NotFound(format!("session {} not found", fence.session_id)))?;

    let observed_rev = i64_to_u64(rev_i64, "revision")?;
    let observed_holder = EngineId::new(i64_to_u64(holder_i64, "lease_holder")?);
    let observed_epoch = LeaseEpoch::new(i64_to_u64(epoch_i64, "lease_epoch")?);
    let move_state = MoveState::from_db_str(&move_state_str)?;

    if lease_valid != 1 {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: lease is invalidated",
            fence.session_id
        )));
    }
    if observed_epoch != fence.expected_lease_epoch {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: stale lease_epoch (expected {}, active {})",
            fence.session_id,
            fence.expected_lease_epoch.as_u64(),
            observed_epoch.as_u64()
        )));
    }
    if observed_holder != fence.writer_id {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: lease_holder mismatch (writer {}, active holder {})",
            fence.session_id, fence.writer_id, observed_holder
        )));
    }

    match oms_move_kernel::validate_fenced_write_on_node(
        move_state.to_kernel_node_mode(),
        oms_move_kernel::SessionRev::new(observed_rev),
        oms_move_kernel::WriterId::new(observed_holder.as_u64()),
        oms_move_kernel::LeaseEpoch::new(observed_epoch.as_u64()),
        lease_valid == 1,
        oms_move_kernel::SessionRev::new(fence.expected_rev),
        oms_move_kernel::WriterId::new(fence.writer_id.as_u64()),
        oms_move_kernel::LeaseEpoch::new(fence.expected_lease_epoch.as_u64()),
    ) {
        Ok(_) => Ok(()),
        Err(oms_move_kernel::MoveKernelError::SplitBrainBlocked) => {
            Err(SdkError::FenceConflict(format!(
                "fence rejected for session {}: move_state is {}",
                fence.session_id,
                move_state.as_str()
            )))
        }
        Err(oms_move_kernel::MoveKernelError::RevisionMismatch) => {
            Err(SdkError::FenceConflict(format!(
                "fence rejected for session {}: revision CAS mismatch (expected {}, observed {})",
                fence.session_id, fence.expected_rev, observed_rev
            )))
        }
        Err(oms_move_kernel::MoveKernelError::CounterOverflow) => {
            Err(SdkError::Contract(ContractError::IdOverflow("revision")))
        }
        Err(other) => Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {} by verified move kernel: {other:?}",
            fence.session_id
        ))),
    }
}

fn advance_id_counters_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    counters: SessionIdCounters,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let run_i64 = u64_to_i64(counters.next_run_id, "next_run_id")?;
    let attempt_i64 = u64_to_i64(counters.next_attempt_id, "next_attempt_id")?;
    let batch_i64 = u64_to_i64(counters.next_batch_id, "next_batch_id")?;
    let traj_i64 = u64_to_i64(counters.next_trajectory_seq, "next_trajectory_seq")?;

    let changed = tx
        .execute(
            "UPDATE sessions
             SET next_run_id         = MAX(next_run_id, ?1),
                 next_attempt_id     = MAX(next_attempt_id, ?2),
                 next_batch_id       = MAX(next_batch_id, ?3),
                 next_trajectory_seq = MAX(next_trajectory_seq, ?4)
             WHERE session_id = ?5",
            params![run_i64, attempt_i64, batch_i64, traj_i64, session_id_i64],
        )
        .map_err(sqlite_err)?;

    if changed != 1 {
        return Err(SdkError::NotFound(format!(
            "session {session_id} not found"
        )));
    }
    Ok(())
}

fn load_session_context_scope_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
) -> Result<String, SdkError> {
    let header_json: String = tx
        .query_row(
            "SELECT header_json FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;
    let header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    Ok(context_blob_scope(&header.context_scope))
}

fn promote_single_receipt_by_id_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    branch_id_i64: i64,
    injection_id: &str,
) -> Result<(), SdkError> {
    let row: Option<(String, String, i64)> = tx
        .query_row(
            "SELECT delivery_state, receipt_json, erased
             FROM injection_receipts
             WHERE injection_id = ?1 AND session_id = ?2 AND branch_id = ?3",
            params![injection_id, session_id_i64, branch_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let (state_str, json, erased) = row.ok_or_else(|| {
        SdkError::NotFound(format!(
            "injection receipt `{injection_id}` not found for session {session_id_i64} branch {branch_id_i64}"
        ))
    })?;

    if !matches!(state_str.as_str(), "Acknowledged" | "CanonicallyAdopted") {
        return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
            format!(
                "stored injection receipt `{injection_id}` is in state `{state_str}`, cannot transition to CanonicallyAdopted"
            ),
        )));
    }

    let mut receipt: InjectionReceipt = serde_json::from_str(&json)
        .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
    if erased == 0 {
        verify_blob_persisted_tx(
            tx,
            &receipt.rendered_content_ref,
            receipt.rendered_content_digest.as_hex(),
        )?;
    }

    if state_str == "Acknowledged" {
        receipt.delivery_state = DeliveryState::CanonicallyAdopted;
        receipt.validate_delivery_invariants()?;
        let updated_json = serde_json::to_string(&receipt).map_err(|error| {
            SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
        })?;
        let delivered_at_i64 = u64_to_i64(
            receipt.delivered_at_unix_ms.unwrap_or(0),
            "delivered_at_unix_ms",
        )?;
        tx.execute(
            "UPDATE injection_receipts
             SET delivery_state = 'CanonicallyAdopted',
                 delivered_at = ?1,
                 receipt_json = ?2
             WHERE injection_id = ?3 AND session_id = ?4 AND branch_id = ?5",
            params![
                delivered_at_i64,
                updated_json,
                injection_id,
                session_id_i64,
                branch_id_i64
            ],
        )
        .map_err(sqlite_err)?;
    }

    Ok(())
}

fn promote_inline_receipt_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    branch_id: BranchId,
    receipt: &mut InjectionReceipt,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;

    verify_blob_persisted_tx(
        tx,
        &receipt.rendered_content_ref,
        receipt.rendered_content_digest.as_hex(),
    )?;

    let existing_state: Option<String> = tx
        .query_row(
            "SELECT delivery_state FROM injection_receipts
             WHERE injection_id = ?1 AND session_id = ?2 AND branch_id = ?3",
            params![receipt.injection_id, session_id_i64, branch_id_i64],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;

    match existing_state.as_deref() {
        Some("Acknowledged" | "CanonicallyAdopted") => {
            receipt.delivery_state = DeliveryState::CanonicallyAdopted;
            receipt.validate_delivery_invariants()?;
            let updated_json = serde_json::to_string(receipt).map_err(|error| {
                SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
            })?;
            let delivered_at_i64 = u64_to_i64(
                receipt.delivered_at_unix_ms.unwrap_or(0),
                "delivered_at_unix_ms",
            )?;
            tx.execute(
                "UPDATE injection_receipts
                 SET delivery_state = 'CanonicallyAdopted',
                     delivered_at = ?1,
                     receipt_json = ?2
                 WHERE injection_id = ?3 AND session_id = ?4 AND branch_id = ?5",
                params![
                    delivered_at_i64,
                    updated_json,
                    receipt.injection_id,
                    session_id_i64,
                    branch_id_i64
                ],
            )
            .map_err(sqlite_err)?;
        }
        Some(other) => {
            return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
                format!(
                    "stored injection receipt `{}` is in state `{other}`, cannot transition to CanonicallyAdopted",
                    receipt.injection_id
                ),
            )));
        }
        None => {
            receipt.delivery_state = DeliveryState::CanonicallyAdopted;
            receipt.validate_delivery_invariants()?;
            let receipt_json = serde_json::to_string(receipt).map_err(|error| {
                SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
            })?;
            insert_injection_receipt_tx(tx, session_id, branch_id, receipt, &receipt_json)?;
        }
    }
    Ok(())
}

fn insert_canonical_message_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    branch_id: BranchId,
    message: &CanonicalMessage,
    message_json: &str,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;

    let parent_seq_i64: Option<i64> = if let Some(parent_entry_id) = message.parent_entry_id {
        let parent_entry_i64 = u64_to_i64(parent_entry_id, "parent_entry_id")?;
        let found: Option<i64> = tx
            .query_row(
                "SELECT seq FROM canonical_transcript
                 WHERE session_id = ?1 AND branch_id = ?2 AND entry_id = ?3",
                params![session_id_i64, branch_id_i64, parent_entry_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        if let Some(seq) = found {
            Some(seq)
        } else {
            // Fallback for cross-branch forks referencing an ancestor entry in the same session.
            let cross_branch: Option<i64> = tx
                .query_row(
                    "SELECT seq FROM canonical_transcript
                     WHERE session_id = ?1 AND entry_id = ?2
                     ORDER BY seq ASC LIMIT 1",
                    params![session_id_i64, parent_entry_i64],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;
            Some(cross_branch.ok_or_else(|| {
                SdkError::InvalidArgument(format!(
                    "parent_entry_id {parent_entry_id} not found in canonical_transcript for session {session_id}"
                ))
            })?)
        }
    } else {
        None
    };

    let entry_id_i64 = u64_to_i64(message.entry_id, "entry_id")?;
    let parent_entry_i64 = match message.parent_entry_id {
        Some(parent_id) => Some(u64_to_i64(parent_id, "parent_entry_id")?),
        None => None,
    };
    let msg_created_i64 = u64_to_i64(message.created_at_unix_ms, "created_at_unix_ms")?;

    tx.execute(
        "INSERT INTO canonical_transcript
            (session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            session_id_i64,
            branch_id_i64,
            entry_id_i64,
            parent_seq_i64,
            parent_entry_i64,
            message_json,
            msg_created_i64
        ],
    )
    .map_err(|error| match &error {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            SdkError::FenceConflict(format!(
                "canonical transcript constraint violation (duplicate entry_id or invalid parent): {error}"
            ))
        }
        _ => sqlite_err(error),
    })?;

    Ok(())
}

fn verify_retention_blob_authorized_tx(
    tx: &Transaction<'_>,
    payload_ref: &BlobRef,
    sess_scope: &str,
    ctx_scope: &str,
) -> Result<(), SdkError> {
    let expected_hex = sha256_hex_from_blob_ref(payload_ref)?;
    verify_blob_persisted_tx(tx, payload_ref, &expected_hex)?;

    let authorized: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM blob_scopes
             WHERE blob_ref = ?1 AND session_scope IN (?2, ?3, ?4)
             LIMIT 1",
            params![
                payload_ref.as_str(),
                sess_scope,
                ctx_scope,
                UNSCOPED_BLOB_SCOPE
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;

    if authorized.is_none() {
        return Err(SdkError::CapabilityDenied(format!(
            "retention payload blob `{payload_ref}` is not authorized for scope `{sess_scope}`"
        )));
    }
    Ok(())
}

fn insert_retention_record_tx(
    tx: &Transaction<'_>,
    record: &RetentionRecord,
) -> Result<(), SdkError> {
    let rec_session_i64 = u64_to_i64(record.session_id.as_u64(), "session_id")?;
    let rec_branch_i64 = u64_to_i64(record.branch_id.as_u64(), "branch_id")?;
    let created_at_i64 = u64_to_i64(record.created_at_unix_ms, "created_at_unix_ms")?;
    let acked_at_i64 = match record.acknowledged_at_unix_ms {
        Some(ts) => Some(u64_to_i64(ts, "acknowledged_at_unix_ms")?),
        None => None,
    };
    let record_json = serde_json::to_string(record).map_err(|error| {
        SdkError::Internal(format!("failed to serialize RetentionRecord: {error}"))
    })?;
    tx.execute(
        "INSERT OR IGNORE INTO retention_outbox
            (idempotency_key, session_id, branch_id, module_id, record_json, status, created_at, acked_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            record.idempotency_key.as_str(),
            rec_session_i64,
            rec_branch_i64,
            record.module_id.as_str(),
            record_json,
            retention_status_to_db(record.status),
            created_at_i64,
            acked_at_i64
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

fn authorize_blob_for_child_tx(
    tx: &Transaction<'_>,
    blob_ref_str: &str,
    parent_sess_scope: &str,
    parent_ctx_scope: &str,
    child_sess_scope: &str,
) -> Result<(), SdkError> {
    let parent_authorized: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM blob_scopes
             WHERE blob_ref = ?1 AND session_scope IN (?2, ?3, ?4)
             LIMIT 1",
            params![
                blob_ref_str,
                parent_sess_scope,
                parent_ctx_scope,
                UNSCOPED_BLOB_SCOPE
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if parent_authorized.is_none() {
        return Err(SdkError::CapabilityDenied(format!(
            "parent session scope `{parent_sess_scope}` is not authorized to fork blob `{blob_ref_str}`"
        )));
    }
    tx.execute(
        "INSERT OR IGNORE INTO blob_scopes (blob_ref, session_scope) VALUES (?1, ?2)",
        params![blob_ref_str, child_sess_scope],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

fn compute_forked_injection_id(
    child_session_id: SessionId,
    child_branch_id: BranchId,
    parent_injection_id: &str,
    receipt: &InjectionReceipt,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-fork-injection-receipt:v1\n");
    hasher.update(child_session_id.as_u64().to_be_bytes());
    hasher.update(child_branch_id.as_u64().to_be_bytes());
    hasher.update((parent_injection_id.len() as u64).to_be_bytes());
    hasher.update(parent_injection_id.as_bytes());
    hasher.update(receipt.ordering_key.as_bytes());
    hasher.update(b"\n");
    hasher.update(receipt.rendered_content_digest.as_hex().as_bytes());
    let hex_str = hex::encode(hasher.finalize());
    format!(
        "inj:s{}:b{}:{hex_str:.32}",
        child_session_id.as_u64(),
        child_branch_id.as_u64()
    )
}

fn adopt_acknowledged_receipts_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    branch_id_i64: i64,
) -> Result<(), SdkError> {
    let mut to_adopt: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT injection_id, receipt_json FROM injection_receipts
                 WHERE session_id = ?1 AND branch_id = ?2 AND delivery_state = 'Acknowledged'",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id_i64, branch_id_i64], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(sqlite_err)?;
        for row in rows {
            to_adopt.push(row.map_err(sqlite_err)?);
        }
    }

    for (injection_id, json) in to_adopt {
        let mut receipt: InjectionReceipt = serde_json::from_str(&json)
            .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
        receipt.delivery_state = DeliveryState::CanonicallyAdopted;
        receipt.validate_delivery_invariants()?;
        let updated_json = serde_json::to_string(&receipt).map_err(|error| {
            SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
        })?;
        tx.execute(
            "UPDATE injection_receipts
             SET delivery_state = 'CanonicallyAdopted', receipt_json = ?1
             WHERE injection_id = ?2 AND session_id = ?3 AND branch_id = ?4 AND delivery_state = 'Acknowledged'",
            params![updated_json, injection_id, session_id_i64, branch_id_i64],
        )
        .map_err(sqlite_err)?;
    }

    Ok(())
}

fn erase_receipt_content_tx(
    tx: &Transaction<'_>,
    injection_id: &str,
    erased_at_unix_ms: u64,
) -> Result<(), SdkError> {
    let row: Option<(i64, String)> = tx
        .query_row(
            "SELECT session_id, receipt_json FROM injection_receipts WHERE injection_id = ?1",
            params![injection_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let (session_id_i64, receipt_json) = row.ok_or_else(|| {
        SdkError::NotFound(format!("injection receipt `{injection_id}` not found"))
    })?;

    let receipt: InjectionReceipt = serde_json::from_str(&receipt_json)
        .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;

    let erased_at_i64 = u64_to_i64(erased_at_unix_ms, "erased_at_unix_ms")?;
    tx.execute(
        "UPDATE injection_receipts SET erased = 1, erased_at = ?1 WHERE injection_id = ?2",
        params![erased_at_i64, injection_id],
    )
    .map_err(sqlite_err)?;

    // Check if any OTHER non-erased receipt in the same session still references this blob.
    let mut still_referenced_in_session = false;
    {
        let mut stmt = tx
            .prepare(
                "SELECT receipt_json FROM injection_receipts
                 WHERE session_id = ?1 AND erased = 0 AND injection_id != ?2",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id_i64, injection_id], |columns| {
                columns.get::<_, String>(0)
            })
            .map_err(sqlite_err)?;
        for row in rows {
            let other_json = row.map_err(sqlite_err)?;
            let other: InjectionReceipt = serde_json::from_str(&other_json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            if other.rendered_content_ref == receipt.rendered_content_ref {
                still_referenced_in_session = true;
                break;
            }
        }
    }

    let session_id = SessionId::new(i64_to_u64(session_id_i64, "session_id")?);
    let scope = session_blob_scope(session_id);

    if !still_referenced_in_session {
        tx.execute(
            "DELETE FROM blob_scopes WHERE blob_ref = ?1 AND session_scope = ?2",
            params![receipt.rendered_content_ref.as_str(), scope],
        )
        .map_err(sqlite_err)?;
    }

    // If no authorized scopes remain for this blob, physically delete the payload bytes.
    let remaining_scopes: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM blob_scopes WHERE blob_ref = ?1",
            params![receipt.rendered_content_ref.as_str()],
            |columns| columns.get(0),
        )
        .map_err(sqlite_err)?;

    if remaining_scopes == 0 {
        tx.execute(
            "DELETE FROM blobs WHERE blob_ref = ?1",
            params![receipt.rendered_content_ref.as_str()],
        )
        .map_err(sqlite_err)?;
    }

    Ok(())
}

const fn is_terminal_lifecycle_state(state: EffectLifecycleState) -> bool {
    matches!(
        state,
        EffectLifecycleState::Completed
            | EffectLifecycleState::Failed
            | EffectLifecycleState::Denied
            | EffectLifecycleState::Cancelled
            | EffectLifecycleState::OutcomeUnknown
            | EffectLifecycleState::Recorded
    )
}
