//! SQLite WAL schema initialization, pragmas, state conversions, and scope key helpers.

use oms_contracts::{
    BlobRef, ContentDigest, ContractError, DeliveryState, EffectLifecycleState,
    ExecutionContextScope, RetentionStatus, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Scope identifier used by unscoped `SessionStore::store_blob` / `load_blob`.
///
/// Blobs stored with a specific session or context scope are NEVER accessible
/// under this unscoped tag (content digest is an identifier, not ambient permission).
pub const UNSCOPED_BLOB_SCOPE: &str = "unscoped";

/// Session move state gating fenced storage mutations (RFC-0001 §3.2, §4.4 Slot 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MoveState {
    /// Normal active session permitting fenced mutations.
    Active,
    /// Session is locally frozen for migration/export; all normal mutations are rejected.
    Frozen,
    /// Source node is fenced for outbound 2PC move preparation; all mutations are blocked.
    PreparingMove,
    /// Source node has permanently transferred authority to destination; all mutations are blocked.
    MovedOut,
    /// Destination node holds staged inbound snapshot awaiting coordinator commit; all mutations are blocked.
    PreparedInbound,
    /// Destination node aborted inbound staging during 2PC rollback; all mutations are blocked.
    AbortedInbound,
}

impl MoveState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Frozen => "Frozen",
            Self::PreparingMove => "PreparingMove",
            Self::MovedOut => "MovedOut",
            Self::PreparedInbound => "PreparedInbound",
            Self::AbortedInbound => "AbortedInbound",
        }
    }

    pub fn from_db_str(raw: &str) -> Result<Self, SdkError> {
        match raw {
            "Active" => Ok(Self::Active),
            "Frozen" => Ok(Self::Frozen),
            "PreparingMove" => Ok(Self::PreparingMove),
            "MovedOut" => Ok(Self::MovedOut),
            "PreparedInbound" => Ok(Self::PreparedInbound),
            "AbortedInbound" => Ok(Self::AbortedInbound),
            other => Err(SdkError::Internal(format!(
                "corrupt move_state in sessions table: `{other}`"
            ))),
        }
    }

    pub const fn permits_mutation(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Map [`MoveState`] onto the Verus-verified [`oms_move_kernel::NodeMoveMode`].
    pub const fn to_kernel_node_mode(self) -> oms_move_kernel::NodeMoveMode {
        match self {
            Self::Active => oms_move_kernel::NodeMoveMode::Active,
            Self::Frozen | Self::PreparingMove => oms_move_kernel::NodeMoveMode::PreparingMove,
            Self::MovedOut => oms_move_kernel::NodeMoveMode::MovedOut,
            Self::PreparedInbound => oms_move_kernel::NodeMoveMode::PreparedInbound,
            Self::AbortedInbound => oms_move_kernel::NodeMoveMode::AbortedInbound,
        }
    }
}

/// Apply mandatory SQLite durability & referential integrity pragmas.
pub(crate) fn configure_pragmas(conn: &Connection, expect_wal: bool) -> Result<(), SdkError> {
    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
        .map_err(sqlite_err)?;

    if expect_wal && !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(SdkError::Internal(format!(
            "failed to enable SQLite WAL mode; got `{journal_mode}`"
        )));
    }

    conn.execute_batch(
        "PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(sqlite_err)?;

    Ok(())
}

/// Initialize the RFC-0001 §2.1 & §4.4 separated storage schema idempotently.
pub(crate) fn initialize_schema(conn: &Connection) -> Result<(), SdkError> {
    conn.execute_batch(
        "BEGIN IMMEDIATE;

        -- 1. Session headers, optimistic revision, write lease fencing, and move state.
        CREATE TABLE IF NOT EXISTS sessions (
            session_id      INTEGER PRIMARY KEY,
            header_json     TEXT NOT NULL,
            title           TEXT,
            revision        INTEGER NOT NULL CHECK (revision >= 0),
            lease_holder    INTEGER NOT NULL,
            lease_epoch     INTEGER NOT NULL CHECK (lease_epoch >= 1),
            lease_valid     INTEGER NOT NULL CHECK (lease_valid IN (0, 1)),
            move_state      TEXT NOT NULL CHECK (
                move_state IN (
                    'Active',
                    'Frozen',
                    'PreparingMove',
                    'MovedOut',
                    'PreparedInbound',
                    'AbortedInbound'
                )
            )
        );

        -- 2. History #1: Durable Execution Journal (crash recovery, MayHaveDispatched, outcomes).
        CREATE TABLE IF NOT EXISTS execution_journal (
            seq             INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id      INTEGER NOT NULL,
            branch_id       INTEGER NOT NULL,
            journal_seq     INTEGER NOT NULL CHECK (journal_seq >= 1),
            entry_json      TEXT NOT NULL,
            effect_id       INTEGER,
            logical_call_id INTEGER,
            lifecycle_state TEXT NOT NULL CHECK (
                lifecycle_state IN (
                    'proposed',
                    'prepared',
                    'authorized',
                    'dispatch_committed',
                    'dispatched',
                    'completed',
                    'failed',
                    'denied',
                    'cancelled',
                    'outcome_unknown',
                    'recorded'
                )
            ),
            created_at      INTEGER NOT NULL,
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE,
            UNIQUE (session_id, journal_seq)
        );
        CREATE INDEX IF NOT EXISTS idx_execution_journal_session_seq
            ON execution_journal (session_id, seq);
        CREATE INDEX IF NOT EXISTS idx_execution_journal_effect
            ON execution_journal (session_id, effect_id, seq);

        -- 3. History #2: Append-only Canonical Transcript arena (parent_seq < seq).
        CREATE TABLE IF NOT EXISTS canonical_transcript (
            seq             INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id      INTEGER NOT NULL,
            branch_id       INTEGER NOT NULL,
            entry_id        INTEGER NOT NULL CHECK (entry_id >= 1),
            parent_seq      INTEGER CHECK (parent_seq IS NULL OR parent_seq < seq),
            parent_entry_id INTEGER CHECK (parent_entry_id IS NULL OR parent_entry_id < entry_id),
            message_json    TEXT NOT NULL,
            created_at      INTEGER NOT NULL,
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE,
            UNIQUE (session_id, branch_id, entry_id)
        );
        CREATE INDEX IF NOT EXISTS idx_canonical_transcript_branch
            ON canonical_transcript (session_id, branch_id, entry_id);

        -- 4. Atomic Retention Outbox keyed by deterministic idempotency_key.
        CREATE TABLE IF NOT EXISTS retention_outbox (
            idempotency_key TEXT PRIMARY KEY,
            session_id      INTEGER NOT NULL,
            branch_id       INTEGER NOT NULL,
            module_id       TEXT NOT NULL,
            record_json     TEXT NOT NULL,
            status          TEXT NOT NULL CHECK (status IN ('Requested', 'Acknowledged', 'Deleted')),
            created_at      INTEGER NOT NULL,
            acked_at        INTEGER,
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE,
            CHECK (status != 'Acknowledged' OR acked_at IS NOT NULL)
        );
        CREATE INDEX IF NOT EXISTS idx_retention_outbox_pending
            ON retention_outbox (session_id, status, created_at);

        -- 5. Durable Prompt Injection Receipts enforcing RFC-0001 §2.2 rule 6 / R12 delivery invariants.
        CREATE TABLE IF NOT EXISTS injection_receipts (
            injection_id    TEXT PRIMARY KEY,
            session_id      INTEGER NOT NULL,
            branch_id       INTEGER NOT NULL,
            ordering_key    TEXT NOT NULL,
            receipt_json    TEXT NOT NULL,
            delivery_state  TEXT NOT NULL CHECK (
                delivery_state IN (
                    'Frozen',
                    'Submitted',
                    'Acknowledged',
                    'CanonicallyAdopted',
                    'NotDelivered',
                    'DeliveryUnknown'
                )
            ),
            delivered_at    INTEGER,
            erased          INTEGER NOT NULL DEFAULT 0 CHECK (erased IN (0, 1)),
            erased_at       INTEGER,
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE,
            CHECK (
                (delivery_state IN ('Acknowledged', 'CanonicallyAdopted') AND delivered_at IS NOT NULL)
                OR
                (delivery_state IN ('Frozen', 'Submitted', 'NotDelivered', 'DeliveryUnknown') AND delivered_at IS NULL)
            )
        );
        CREATE INDEX IF NOT EXISTS idx_injection_receipts_session_branch
            ON injection_receipts (session_id, branch_id, delivery_state, ordering_key);

        -- 6. Content-addressed Blobs with explicit authorized scopes (digest is NOT permission).
        CREATE TABLE IF NOT EXISTS blobs (
            blob_ref        TEXT PRIMARY KEY,
            session_scope   TEXT NOT NULL,
            bytes           BLOB NOT NULL,
            sha256_hex      TEXT NOT NULL CHECK (length(sha256_hex) = 64)
        );

        -- Per-scope authorization table allowing deduplicated immutable bytes without
        -- granting ambient read permission across sessions or scopes.
        CREATE TABLE IF NOT EXISTS blob_scopes (
            blob_ref        TEXT NOT NULL,
            session_scope   TEXT NOT NULL,
            PRIMARY KEY (blob_ref, session_scope),
            FOREIGN KEY (blob_ref) REFERENCES blobs(blob_ref) ON DELETE CASCADE
        );

        -- 7. Per-session local 2PC move participation metadata (RFC-0001 §4.4 Slot 4).
        CREATE TABLE IF NOT EXISTS session_move_node_state (
            session_id          INTEGER PRIMARY KEY,
            local_node_id       INTEGER NOT NULL CHECK (local_node_id >= 1),
            role                TEXT NOT NULL CHECK (role IN ('Source', 'Destination')),
            active_tx_id        INTEGER CHECK (active_tx_id IS NULL OR active_tx_id >= 1),
            peer_node_id        INTEGER CHECK (peer_node_id IS NULL OR peer_node_id >= 1),
            snapshot_revision   INTEGER NOT NULL CHECK (snapshot_revision >= 0),
            snapshot_digest_hex TEXT NOT NULL CHECK (length(snapshot_digest_hex) = 64),
            updated_at          INTEGER NOT NULL
        );

        COMMIT;",
    )
    .map_err(sqlite_err)?;

    Ok(())
}

/// Canonical session scope key for blob authorization (`"session:<id>"`).
pub fn session_blob_scope(session_id: SessionId) -> String {
    format!("session:{}", session_id.as_u64())
}

/// Canonical execution context scope key for scoped blobs & receipt authorization.
pub fn context_blob_scope(scope: &ExecutionContextScope) -> String {
    match scope {
        ExecutionContextScope::UserGlobal => "scope:user_global".to_owned(),
        ExecutionContextScope::Profile { profile_id } => format!("scope:profile:{profile_id}"),
        ExecutionContextScope::Project {
            project_fingerprint,
            ..
        } => format!("scope:project:{}", project_fingerprint.as_hex()),
        ExecutionContextScope::Session {
            session_id,
            branch_id,
        } => format!(
            "scope:session:{}:branch:{}",
            session_id.as_u64(),
            branch_id.as_u64()
        ),
    }
}

/// Build the canonical content-addressed [`BlobRef`] (`blob:sha256:<hex>`).
pub fn blob_ref_for_digest(digest: &ContentDigest) -> Result<BlobRef, SdkError> {
    BlobRef::new(format!("blob:sha256:{}", digest.as_hex())).map_err(SdkError::from)
}

/// Compute lowercase hex SHA-256 of `bytes`.
pub(crate) fn compute_sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Verify that `bytes` hashes to `expected_digest` and return the canonical `BlobRef`.
pub(crate) fn verify_digest_and_blob_ref(
    expected_digest: &ContentDigest,
    bytes: &[u8],
) -> Result<(BlobRef, String), SdkError> {
    let actual_hex = compute_sha256_hex(bytes);
    if actual_hex != expected_digest.as_hex() {
        return Err(SdkError::InvalidArgument(format!(
            "blob SHA-256 digest mismatch: expected {}, computed {}",
            expected_digest.as_hex(),
            actual_hex
        )));
    }
    let blob_ref = blob_ref_for_digest(expected_digest)?;
    Ok((blob_ref, actual_hex))
}

pub(crate) const fn lifecycle_state_to_db(state: EffectLifecycleState) -> &'static str {
    match state {
        EffectLifecycleState::Proposed => "proposed",
        EffectLifecycleState::Prepared => "prepared",
        EffectLifecycleState::Authorized => "authorized",
        EffectLifecycleState::DispatchCommitted => "dispatch_committed",
        EffectLifecycleState::Dispatched => "dispatched",
        EffectLifecycleState::Completed => "completed",
        EffectLifecycleState::Failed => "failed",
        EffectLifecycleState::Denied => "denied",
        EffectLifecycleState::Cancelled => "cancelled",
        EffectLifecycleState::OutcomeUnknown => "outcome_unknown",
        EffectLifecycleState::Recorded => "recorded",
    }
}

pub(crate) const fn delivery_state_to_db(state: DeliveryState) -> &'static str {
    match state {
        DeliveryState::Frozen => "Frozen",
        DeliveryState::Submitted => "Submitted",
        DeliveryState::Acknowledged => "Acknowledged",
        DeliveryState::CanonicallyAdopted => "CanonicallyAdopted",
        DeliveryState::NotDelivered => "NotDelivered",
        DeliveryState::DeliveryUnknown => "DeliveryUnknown",
    }
}

pub(crate) const fn retention_status_to_db(status: RetentionStatus) -> &'static str {
    match status {
        RetentionStatus::RetentionRequested => "Requested",
        RetentionStatus::BackendAcknowledged => "Acknowledged",
        RetentionStatus::Deleted => "Deleted",
    }
}

/// Validate legal `DeliveryState` transitions per RFC-0001 §2.2 rule 6 / R12.
pub(crate) fn validate_delivery_transition(
    from: DeliveryState,
    to: DeliveryState,
) -> Result<(), SdkError> {
    let legal = matches!(
        (from, to),
        (DeliveryState::Frozen, DeliveryState::Submitted)
            | (DeliveryState::Frozen, DeliveryState::NotDelivered)
            | (DeliveryState::Submitted, DeliveryState::Acknowledged)
            | (DeliveryState::Submitted, DeliveryState::NotDelivered)
            | (DeliveryState::Submitted, DeliveryState::DeliveryUnknown)
            | (DeliveryState::Acknowledged, DeliveryState::CanonicallyAdopted)
    );
    if !legal {
        return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
            format!("illegal injection receipt transition: {from:?} -> {to:?}"),
        )));
    }
    Ok(())
}

pub(crate) fn u64_to_i64(value: u64, field: &str) -> Result<i64, SdkError> {
    i64::try_from(value).map_err(|_| {
        SdkError::InvalidArgument(format!("field `{field}` value {value} exceeds SQLite i64::MAX"))
    })
}

pub(crate) fn i64_to_u64(value: i64, field: &str) -> Result<u64, SdkError> {
    u64::try_from(value).map_err(|_| {
        SdkError::Internal(format!(
            "corrupt negative integer in column `{field}`: {value}"
        ))
    })
}

pub(crate) fn now_unix_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(crate) fn sqlite_err(err: rusqlite::Error) -> SdkError {
    SdkError::Internal(format!("sqlite error: {err}"))
}
