//! `SqliteSessionStore` — Fenced transactional SQLite WAL implementation of
//! `oms_sdk::SessionStore` and extended runtime storage APIs (RFC-0001 §2.1, §4.4 Slot 4).

use crate::schema::{
    configure_pragmas, delivery_state_to_db, i64_to_u64, initialize_schema, lifecycle_state_to_db,
    now_unix_ms, retention_status_to_db, session_blob_scope, sqlite_err, u64_to_i64,
    validate_delivery_transition, verify_digest_and_blob_ref, MoveState, UNSCOPED_BLOB_SCOPE,
};
use async_trait::async_trait;
use oms_contracts::{
    BlobRef, BranchId, CanonicalMessage, ContentDigest, ContractError, DeliveryState,
    EffectLifecycleState, EngineId, ExecutionContextScope, IdempotencyKey, InjectionReceipt,
    JournalEntry, LeaseEpoch, RetentionRecord, RetentionStatus, SessionHeader, SessionId,
    StorageFence,
};
use oms_sdk::{SdkError, SessionStore};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Stored injection receipt metadata including deletion-override erasure status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredInjectionReceipt {
    pub receipt: InjectionReceipt,
    pub erased: bool,
    pub erased_at_unix_ms: Option<u64>,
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
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        SdkError::Internal(format!(
                            "failed to create parent directory `{}`: {err}",
                            parent.display()
                        ))
                    })?;
                    false
                }
                Err(e) => {
                    return Err(SdkError::Internal(format!(
                        "failed to stat parent directory `{}`: {e}",
                        parent.display()
                    )));
                }
            };

            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let canon = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                let is_shared_dir = matches!(
                    canon.to_str(),
                    Some("/" | "/tmp" | "/var/tmp" | "/dev/shm")
                ) || std::env::var_os("HOME")
                    .is_some_and(|home| Path::new(&home) == canon.as_path());

                let owned_by_self = std::fs::metadata("/proc/self")
                    .ok()
                    .zip(std::fs::metadata(parent).ok())
                    .is_some_and(|(self_meta, dir_meta)| self_meta.uid() == dir_meta.uid());

                if (!existed || owned_by_self) && !is_shared_dir {
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                        .map_err(|e| {
                            SdkError::Internal(format!(
                                "failed to set 0o700 on SQLite parent directory `{}`: {e}",
                                parent.display()
                            ))
                        })?;
                }
            }
        }
    }

    Ok(())
}

pub(crate) fn harden_sqlite_db_files(path: &Path) -> Result<(), SdkError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            SdkError::Internal(format!(
                "failed to set 0o600 on SQLite database `{}`: {e}",
                path.display()
            ))
        })?;
        // Best-effort restrict WAL/SHM sidecar files if SQLite created them.
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = Path::new(&sidecar);
            if let Ok(meta) = std::fs::symlink_metadata(sidecar_path) {
                if !meta.file_type().is_symlink() && meta.is_file() {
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
        let header_json = serde_json::to_string(&header)
            .map_err(|e| SdkError::Internal(format!("failed to serialize SessionHeader: {e}")))?;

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
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (header_json, revision_i64, current_epoch_i64, move_state_str) = row
            .ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;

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
            .map_err(|e| SdkError::Internal(format!("corrupt header_json: {e}")))?;
        header.lease_holder = new_writer_id;
        header.lease_epoch = new_lease_epoch;
        header.revision = i64_to_u64(revision_i64, "revision")?;
        header.updated_at_unix_ms = now_unix_ms();

        let updated_json = serde_json::to_string(&header)
            .map_err(|e| SdkError::Internal(format!("failed to serialize SessionHeader: {e}")))?;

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
            return Err(SdkError::NotFound(format!("session {session_id} not found")));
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
            Some(s) => MoveState::from_db_str(&s),
            None => Err(SdkError::NotFound(format!("session {session_id} not found"))),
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
                |r| r.get(0),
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
        let receipt_json = serde_json::to_string(receipt)
            .map_err(|e| SdkError::Internal(format!("failed to serialize InjectionReceipt: {e}")))?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        // RFC-0001 §4.4 Slot 4: persist blob -> verify digest -> commit referencing entry.
        persist_verified_blob_tx(&tx, &expected_blob_ref, &scope, content_bytes, &sha256_hex)?;
        verify_blob_persisted_tx(&tx, &expected_blob_ref, &sha256_hex)?;

        insert_injection_receipt_tx(&tx, fence.session_id, fence.branch_id, receipt, &receipt_json)?;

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
        receipt.validate_delivery_invariants()?;

        let receipt_json = serde_json::to_string(receipt)
            .map_err(|e| SdkError::Internal(format!("failed to serialize InjectionReceipt: {e}")))?;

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

        insert_injection_receipt_tx(&tx, fence.session_id, fence.branch_id, receipt, &receipt_json)?;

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
        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;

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
                |r| r.get(0),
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
            .map_err(|e| SdkError::Internal(format!("corrupt receipt_json: {e}")))?;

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

        let updated_json = serde_json::to_string(&receipt)
            .map_err(|e| SdkError::Internal(format!("failed to serialize InjectionReceipt: {e}")))?;
        let delivered_at_i64 = match receipt.delivered_at_unix_ms {
            Some(ts) => Some(u64_to_i64(ts, "delivered_at_unix_ms")?),
            None => None,
        };

        tx.execute(
            "UPDATE injection_receipts
             SET receipt_json = ?1, delivery_state = ?2, delivered_at = ?3
             WHERE injection_id = ?4 AND session_id = ?5 AND branch_id = ?6",
            params![
                updated_json,
                delivery_state_to_db(new_state),
                delivered_at_i64,
                injection_id,
                session_id_i64,
                branch_id_i64
            ],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok((new_rev, receipt))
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
                |r| r.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        match json {
            Some(j) => serde_json::from_str(&j)
                .map(Some)
                .map_err(|e| SdkError::Internal(format!("corrupt receipt_json: {e}"))),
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
        Ok(records.into_iter().map(|r| r.receipt).collect())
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
            .query_map(params![session_id_i64, branch_id_i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (json, erased_int, erased_at_opt) = row.map_err(sqlite_err)?;
            let receipt: InjectionReceipt = serde_json::from_str(&json)
                .map_err(|e| SdkError::Internal(format!("corrupt receipt_json: {e}")))?;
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
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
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
            .map_err(|e| SdkError::Internal(format!("corrupt receipt_json: {e}")))?;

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
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(sqlite_err)?;
            for row in rows {
                let (id, json) = row.map_err(sqlite_err)?;
                let receipt: InjectionReceipt = serde_json::from_str(&json)
                    .map_err(|e| SdkError::Internal(format!("corrupt receipt_json: {e}")))?;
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
            .query_map(params![session_id_i64], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(sqlite_err)?;

        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        enum EffectKey {
            Effect(u64),
            LogicalCall(u64),
            Row(i64),
        }

        let mut resolved_effects: HashSet<u64> = HashSet::new();
        let mut resolved_calls: HashSet<u64> = HashSet::new();
        let mut latest_by_key: HashMap<EffectKey, (i64, JournalEntry)> = HashMap::new();

        for row in rows {
            let (seq, json) = row.map_err(sqlite_err)?;
            let entry: JournalEntry = serde_json::from_str(&json)
                .map_err(|e| SdkError::Internal(format!("corrupt entry_json: {e}")))?;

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
            .query_map(params![session_id_i64], |r| r.get::<_, String>(0))
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let record: RetentionRecord = serde_json::from_str(&json)
                .map_err(|e| SdkError::Internal(format!("corrupt record_json: {e}")))?;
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
            .query_map(params![session_id_i64], |r| r.get::<_, String>(0))
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let record: RetentionRecord = serde_json::from_str(&json)
                .map_err(|e| SdkError::Internal(format!("corrupt record_json: {e}")))?;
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

        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT status, record_json FROM retention_outbox WHERE idempotency_key = ?1",
                params![idempotency_key.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (status, record_json) = row.ok_or_else(|| {
            SdkError::NotFound(format!(
                "retention outbox record `{idempotency_key}` not found"
            ))
        })?;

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
            .map_err(|e| SdkError::Internal(format!("corrupt record_json: {e}")))?;
        record.status = RetentionStatus::BackendAcknowledged;
        record.acknowledged_at_unix_ms = Some(acked_at_unix_ms);
        let updated_json = serde_json::to_string(&record)
            .map_err(|e| SdkError::Internal(format!("failed to serialize RetentionRecord: {e}")))?;

        tx.execute(
            "UPDATE retention_outbox
             SET status = 'Acknowledged', acked_at = ?1, record_json = ?2
             WHERE idempotency_key = ?3 AND status = 'Requested'",
            params![acked_at_i64, updated_json, idempotency_key.as_str()],
        )
        .map_err(sqlite_err)?;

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
                |r| r.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        match row {
            Some(json) => serde_json::from_str(&json)
                .map(Some)
                .map_err(|e| SdkError::Internal(format!("corrupt header_json: {e}"))),
            None => Ok(None),
        }
    }

    fn upsert_header_sync(&self, header: SessionHeader) -> Result<(), SdkError> {
        if header.lease_epoch.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "lease_epoch",
            )));
        }

        let session_id_i64 = u64_to_i64(header.session_id.as_u64(), "session_id")?;
        let revision_i64 = u64_to_i64(header.revision, "revision")?;
        let lease_holder_i64 = u64_to_i64(header.lease_holder.as_u64(), "lease_holder")?;
        let lease_epoch_i64 = u64_to_i64(header.lease_epoch.as_u64(), "lease_epoch")?;
        let header_json = serde_json::to_string(&header)
            .map_err(|e| SdkError::Internal(format!("failed to serialize SessionHeader: {e}")))?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let existing: Option<(i64, i64, i64, i64, String)> = tx
            .query_row(
                "SELECT revision, lease_holder, lease_epoch, lease_valid, move_state
                 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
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
            .query_map(params![session_id_i64, branch_id_i64], |r| {
                r.get::<_, String>(0)
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let msg: CanonicalMessage = serde_json::from_str(&json)
                .map_err(|e| SdkError::Internal(format!("corrupt message_json: {e}")))?;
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
            .query_map(params![session_id_i64], |r| r.get::<_, String>(0))
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let entry: JournalEntry = serde_json::from_str(&json)
                .map_err(|e| SdkError::Internal(format!("corrupt entry_json: {e}")))?;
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
        if journal_entry.session_id != fence.session_id || journal_entry.branch_id != fence.branch_id
        {
            return Err(SdkError::InvalidArgument(format!(
                "journal entry ({}, {}) does not match storage fence ({}, {})",
                journal_entry.session_id, journal_entry.branch_id, fence.session_id, fence.branch_id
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

        // 2. Validate & adopt explicitly referenced injection receipts on the message.
        for receipt in &mut message.injection_receipts {
            verify_blob_persisted_tx(
                &tx,
                &receipt.rendered_content_ref,
                receipt.rendered_content_digest.as_hex(),
            )?;

            let existing_state: Option<String> = tx
                .query_row(
                    "SELECT delivery_state FROM injection_receipts
                     WHERE injection_id = ?1 AND session_id = ?2 AND branch_id = ?3",
                    params![receipt.injection_id, session_id_i64, branch_id_i64],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;

            match existing_state.as_deref() {
                Some("Acknowledged") | Some("CanonicallyAdopted") => {
                    receipt.delivery_state = DeliveryState::CanonicallyAdopted;
                    receipt.validate_delivery_invariants()?;
                    let updated_json = serde_json::to_string(receipt).map_err(|e| {
                        SdkError::Internal(format!("failed to serialize InjectionReceipt: {e}"))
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
                    let receipt_json = serde_json::to_string(receipt).map_err(|e| {
                        SdkError::Internal(format!("failed to serialize InjectionReceipt: {e}"))
                    })?;
                    insert_injection_receipt_tx(
                        &tx,
                        fence.session_id,
                        fence.branch_id,
                        receipt,
                        &receipt_json,
                    )?;
                }
            }
        }

        // 3. Transition ALL remaining `Acknowledged` injection receipts for this session/branch
        //    to `CanonicallyAdopted` in the same atomic transaction (RFC-0001 B1).
        adopt_acknowledged_receipts_tx(&tx, session_id_i64, branch_id_i64)?;

        // 4. Resolve parent_seq and insert into `canonical_transcript` (enforcing parent_seq < seq).
        let parent_seq_i64: Option<i64> = if let Some(parent_entry_id) = message.parent_entry_id {
            let parent_entry_i64 = u64_to_i64(parent_entry_id, "parent_entry_id")?;
            let found: Option<i64> = tx
                .query_row(
                    "SELECT seq FROM canonical_transcript
                     WHERE session_id = ?1 AND branch_id = ?2 AND entry_id = ?3",
                    params![session_id_i64, branch_id_i64, parent_entry_i64],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;

            match found {
                Some(seq) => Some(seq),
                None => {
                    // Fallback for cross-branch forks referencing an ancestor entry in the same session.
                    let cross_branch: Option<i64> = tx
                        .query_row(
                            "SELECT seq FROM canonical_transcript
                             WHERE session_id = ?1 AND entry_id = ?2
                             ORDER BY seq ASC LIMIT 1",
                            params![session_id_i64, parent_entry_i64],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(sqlite_err)?;
                    Some(cross_branch.ok_or_else(|| {
                        SdkError::InvalidArgument(format!(
                            "parent_entry_id {parent_entry_id} not found in canonical_transcript for session {}",
                            fence.session_id
                        ))
                    })?)
                }
            }
        } else {
            None
        };

        let entry_id_i64 = u64_to_i64(message.entry_id, "entry_id")?;
        let parent_entry_i64 = match message.parent_entry_id {
            Some(p) => Some(u64_to_i64(p, "parent_entry_id")?),
            None => None,
        };
        let msg_created_i64 = u64_to_i64(message.created_at_unix_ms, "created_at_unix_ms")?;
        let message_json = serde_json::to_string(&message)
            .map_err(|e| SdkError::Internal(format!("failed to serialize CanonicalMessage: {e}")))?;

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
        .map_err(|e| match &e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                SdkError::FenceConflict(format!(
                    "canonical transcript constraint violation (duplicate entry_id or invalid parent): {e}"
                ))
            }
            _ => sqlite_err(e),
        })?;

        // 5. Insert terminal journal entry into `execution_journal`.
        insert_journal_entry_tx(&tx, journal_entry)?;

        // 6. Enqueue retention outbox records idempotently (duplicate idempotency_key is a no-op).
        for record in retention_outbox {
            let rec_session_i64 = u64_to_i64(record.session_id.as_u64(), "session_id")?;
            let rec_branch_i64 = u64_to_i64(record.branch_id.as_u64(), "branch_id")?;
            let created_at_i64 = u64_to_i64(record.created_at_unix_ms, "created_at_unix_ms")?;
            let acked_at_i64 = match record.acknowledged_at_unix_ms {
                Some(ts) => Some(u64_to_i64(ts, "acknowledged_at_unix_ms")?),
                None => None,
            };
            let record_json = serde_json::to_string(&record).map_err(|e| {
                SdkError::Internal(format!("failed to serialize RetentionRecord: {e}"))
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
            .map_err(|e| SdkError::Internal(format!("storage blocking task failed: {e}")))?
    }

    async fn upsert_header(&self, header: SessionHeader) -> Result<(), SdkError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.upsert_header_sync(header))
            .await
            .map_err(|e| SdkError::Internal(format!("storage blocking task failed: {e}")))?
    }

    async fn load_transcript(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<CanonicalMessage>, SdkError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.load_transcript_sync(session_id, branch_id))
            .await
            .map_err(|e| SdkError::Internal(format!("storage blocking task failed: {e}")))?
    }

    async fn load_journal(&self, session_id: SessionId) -> Result<Vec<JournalEntry>, SdkError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.load_journal_sync(session_id))
            .await
            .map_err(|e| SdkError::Internal(format!("storage blocking task failed: {e}")))?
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
            .map_err(|e| SdkError::Internal(format!("storage blocking task failed: {e}")))?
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
        .map_err(|e| SdkError::Internal(format!("storage blocking task failed: {e}")))?
    }

    async fn store_blob(&self, digest: &ContentDigest, bytes: &[u8]) -> Result<BlobRef, SdkError> {
        let store = self.clone();
        let digest = digest.clone();
        let bytes = bytes.to_vec();
        tokio::task::spawn_blocking(move || {
            store.store_blob_scoped(UNSCOPED_BLOB_SCOPE, &digest, &bytes)
        })
        .await
        .map_err(|e| SdkError::Internal(format!("storage blocking task failed: {e}")))?
    }

    async fn load_blob(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        let store = self.clone();
        let blob_ref = blob_ref.clone();
        tokio::task::spawn_blocking(move || store.load_blob_scoped(&blob_ref, UNSCOPED_BLOB_SCOPE))
            .await
            .map_err(|e| SdkError::Internal(format!("storage blocking task failed: {e}")))?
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
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let (header_json, rev_i64, holder_i64, epoch_i64, lease_valid, move_state_str) = row
        .ok_or_else(|| SdkError::NotFound(format!("session {} not found", fence.session_id)))?;

    let observed_rev = i64_to_u64(rev_i64, "revision")?;
    let observed_holder = EngineId::new(i64_to_u64(holder_i64, "lease_holder")?);
    let observed_epoch = LeaseEpoch::new(i64_to_u64(epoch_i64, "lease_epoch")?);
    let move_state = MoveState::from_db_str(&move_state_str)?;

    if !require_active_move_state
        && !matches!(move_state, MoveState::Active | MoveState::Frozen)
    {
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
        .map_err(|e| SdkError::Internal(format!("corrupt header_json: {e}")))?;
    header.revision = new_rev;
    header.updated_at_unix_ms = now_unix_ms();
    let updated_header_json = serde_json::to_string(&header)
        .map_err(|e| SdkError::Internal(format!("failed to serialize SessionHeader: {e}")))?;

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

pub(crate) fn insert_journal_entry_tx(tx: &Transaction<'_>, mut entry: JournalEntry) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(entry.session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(entry.branch_id.as_u64(), "branch_id")?;

    let max_seq: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(journal_seq), 0) FROM execution_journal WHERE session_id = ?1",
            params![session_id_i64],
            |r| r.get(0),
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
    let entry_json = serde_json::to_string(&entry)
        .map_err(|e| SdkError::Internal(format!("failed to serialize JournalEntry: {e}")))?;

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
            |r| Ok((r.get(0)?, r.get(1)?)),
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
            |r| Ok((r.get(0)?, r.get(1)?)),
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
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let (bytes, sha256_hex) =
        row.ok_or_else(|| SdkError::NotFound(format!("blob `{blob_ref}` not found")))?;

    let scope_authorized: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM blob_scopes WHERE blob_ref = ?1 AND session_scope = ?2",
            params![blob_ref.as_str(), authorized_scope],
            |r| r.get(0),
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
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
    let delivered_at_i64 = match receipt.delivered_at_unix_ms {
        Some(ts) => Some(u64_to_i64(ts, "delivered_at_unix_ms")?),
        None => None,
    };

    tx.execute(
        "INSERT INTO injection_receipts
            (injection_id, session_id, branch_id, ordering_key, receipt_json, delivery_state, delivered_at, erased, erased_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, NULL)",
        params![
            receipt.injection_id,
            session_id_i64,
            branch_id_i64,
            receipt.ordering_key,
            receipt_json,
            delivery_state_to_db(receipt.delivery_state),
            delivered_at_i64
        ],
    )
    .map_err(|e| match &e {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            SdkError::FenceConflict(format!(
                "injection receipt `{}` constraint violation: {e}",
                receipt.injection_id
            ))
        }
        _ => sqlite_err(e),
    })?;

    Ok(())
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
            .query_map(params![session_id_i64, branch_id_i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(sqlite_err)?;
        for row in rows {
            to_adopt.push(row.map_err(sqlite_err)?);
        }
    }

    for (injection_id, json) in to_adopt {
        let mut receipt: InjectionReceipt = serde_json::from_str(&json)
            .map_err(|e| SdkError::Internal(format!("corrupt receipt_json: {e}")))?;
        receipt.delivery_state = DeliveryState::CanonicallyAdopted;
        receipt.validate_delivery_invariants()?;
        let updated_json = serde_json::to_string(&receipt)
            .map_err(|e| SdkError::Internal(format!("failed to serialize InjectionReceipt: {e}")))?;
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
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let (session_id_i64, receipt_json) = row.ok_or_else(|| {
        SdkError::NotFound(format!("injection receipt `{injection_id}` not found"))
    })?;

    let receipt: InjectionReceipt = serde_json::from_str(&receipt_json)
        .map_err(|e| SdkError::Internal(format!("corrupt receipt_json: {e}")))?;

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
            .query_map(params![session_id_i64, injection_id], |r| {
                r.get::<_, String>(0)
            })
            .map_err(sqlite_err)?;
        for row in rows {
            let other_json = row.map_err(sqlite_err)?;
            let other: InjectionReceipt = serde_json::from_str(&other_json)
                .map_err(|e| SdkError::Internal(format!("corrupt receipt_json: {e}")))?;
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
            |r| r.get(0),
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
