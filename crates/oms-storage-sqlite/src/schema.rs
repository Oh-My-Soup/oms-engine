//! SQLite WAL schema initialization, pragmas, state conversions, and scope key helpers.

use std::{
    collections::HashSet,
    thread,
    time::{Duration, Instant},
};

use oms_contracts::{
    BlobRef, ContentDigest, ContractError, DeliveryState, EffectLifecycleState,
    ExecutionContextScope, RetentionStatus, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::{Connection, ErrorCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// How long to wait for a database that another connection has locked.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// Pause between two attempts to switch a locked database to WAL mode.
const BUSY_PAUSE: Duration = Duration::from_millis(5);

/// Scope identifier used by unscoped `SessionStore::store_blob` / `load_blob`.
///
/// Blobs stored with a specific session or context scope are NEVER accessible
/// under this unscoped tag (content digest is an identifier, not ambient permission).
pub const UNSCOPED_BLOB_SCOPE: &str = "unscoped";

/// What [`context_blob_scope`] puts in front of a scope key.
pub(crate) const CONTEXT_BLOB_SCOPE_PREFIX: &str = "scope:";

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

    pub(crate) fn from_db_str(raw: &str) -> Result<Self, SdkError> {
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
    pub(crate) const fn to_kernel_node_mode(self) -> oms_move_kernel::NodeMoveMode {
        match self {
            Self::Active => oms_move_kernel::NodeMoveMode::Active,
            Self::Frozen | Self::PreparingMove => oms_move_kernel::NodeMoveMode::PreparingMove,
            Self::MovedOut => oms_move_kernel::NodeMoveMode::MovedOut,
            Self::PreparedInbound => oms_move_kernel::NodeMoveMode::PreparedInbound,
            Self::AbortedInbound => oms_move_kernel::NodeMoveMode::AbortedInbound,
        }
    }
}

/// Switch the database to WAL mode and return the mode that it has now.
///
/// SQLite does not use its busy timeout for this switch. It fails at once while another connection
/// does the same or closes, so wait here.
fn enable_wal(conn: &Connection) -> rusqlite::Result<String> {
    let start = Instant::now();
    loop {
        match conn.query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0)) {
            Err(error) if is_locked(&error) && start.elapsed() < BUSY_TIMEOUT => {
                thread::sleep(BUSY_PAUSE);
            }
            switched => return switched,
        }
    }
}

fn is_locked(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

/// Apply mandatory SQLite durability & referential integrity pragmas. On macOS a normal `fsync`
/// leaves data in the cache of the drive, so `fullfsync` is needed there. Other systems ignore it.
pub(crate) fn configure_pragmas(conn: &Connection, expect_wal: bool) -> Result<(), SdkError> {
    let journal_mode = enable_wal(conn).map_err(sqlite_err)?;

    if expect_wal && !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(SdkError::Internal(format!(
            "failed to enable SQLite WAL mode; got `{journal_mode}`"
        )));
    }

    conn.execute_batch(
        "PRAGMA synchronous = FULL;
         PRAGMA fullfsync = ON;
         PRAGMA checkpoint_fullfsync = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA secure_delete = ON;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(sqlite_err)?;

    Ok(())
}

/// Initialize the RFC-0001 §2.1 & §4.4 separated storage schema idempotently.
pub(crate) fn initialize_schema(conn: &Connection) -> Result<(), SdkError> {
    conn.execute_batch(
        "BEGIN IMMEDIATE;

        -- 1. Session headers, optimistic revision, write lease fencing, move state,
        --    durable high-water ID counters, continuation state, and fork lineage.
        CREATE TABLE IF NOT EXISTS sessions (
            session_id          INTEGER PRIMARY KEY,
            header_json         TEXT NOT NULL,
            title               TEXT,
            revision            INTEGER NOT NULL CHECK (revision >= 0),
            lease_holder        INTEGER NOT NULL,
            lease_epoch         INTEGER NOT NULL CHECK (lease_epoch >= 1),
            lease_valid         INTEGER NOT NULL CHECK (lease_valid IN (0, 1)),
            move_state          TEXT NOT NULL CHECK (
                move_state IN (
                    'Active',
                    'Frozen',
                    'PreparingMove',
                    'MovedOut',
                    'PreparedInbound',
                    'AbortedInbound'
                )
            ),
            move_tx_id          INTEGER CHECK (move_tx_id IS NULL OR move_tx_id >= 1),
            next_run_id         INTEGER NOT NULL DEFAULT 1 CHECK (next_run_id >= 1),
            next_attempt_id     INTEGER NOT NULL DEFAULT 1 CHECK (next_attempt_id >= 1),
            next_batch_id       INTEGER NOT NULL DEFAULT 1 CHECK (next_batch_id >= 1),
            next_trajectory_seq INTEGER NOT NULL DEFAULT 1 CHECK (next_trajectory_seq >= 1),
            next_turn_id         INTEGER NOT NULL DEFAULT 1 CHECK (next_turn_id >= 1),
            next_effect_id       INTEGER NOT NULL DEFAULT 1 CHECK (next_effect_id >= 1),
            next_logical_call_id INTEGER NOT NULL DEFAULT 1 CHECK (next_logical_call_id >= 1),
            continuation_json   TEXT,
            parent_session_id   INTEGER CHECK (parent_session_id IS NULL OR parent_session_id >= 1),
            fork_from_branch_id INTEGER CHECK (fork_from_branch_id IS NULL OR fork_from_branch_id >= 1),
            fork_label          TEXT,
            pinned              INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
            session_uuid        TEXT,
            fork_from_entry_id  INTEGER CHECK (fork_from_entry_id IS NULL OR fork_from_entry_id >= 1),
            fork_trigger        TEXT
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
            scope_json      TEXT,
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE,
            CHECK (status != 'Acknowledged' OR acked_at IS NOT NULL)
        );
        CREATE INDEX IF NOT EXISTS idx_retention_outbox_pending
            ON retention_outbox (session_id, status, created_at);

        -- 5. Durable Prompt Injection Receipts enforcing RFC-0001 §2.2 rule 6 / R12 delivery invariants.
        CREATE TABLE IF NOT EXISTS injection_receipts (
            injection_id       TEXT PRIMARY KEY,
            session_id         INTEGER NOT NULL,
            branch_id          INTEGER NOT NULL,
            ordering_key       TEXT NOT NULL,
            receipt_json       TEXT NOT NULL,
            delivery_state     TEXT NOT NULL CHECK (
                delivery_state IN (
                    'Frozen',
                    'Submitted',
                    'Acknowledged',
                    'CanonicallyAdopted',
                    'NotDelivered',
                    'DeliveryUnknown'
                )
            ),
            delivered_at       INTEGER,
            erased             INTEGER NOT NULL DEFAULT 0 CHECK (erased IN (0, 1)),
            erased_at          INTEGER,
            provider_effect_id INTEGER,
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
            stored_at       INTEGER NOT NULL DEFAULT 0,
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
            updated_at          INTEGER NOT NULL,
            blob_scopes_json    TEXT,
            coordinator_id      TEXT
        );

        -- 8. Provider replay attachments of completed exchanges (RFC-0001 §4.4 Slot 1).
        --    `entry_id` is the assistant message, `payload_ref` a blob in the session scope.
        CREATE TABLE IF NOT EXISTS replay_attachments (
            seq             INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id      INTEGER NOT NULL,
            branch_id       INTEGER NOT NULL,
            entry_id        INTEGER NOT NULL CHECK (entry_id >= 1),
            payload_ref     TEXT NOT NULL,
            attachment_json TEXT NOT NULL,
            created_at      INTEGER NOT NULL,
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_replay_attachments_session_branch
            ON replay_attachments (session_id, branch_id, seq);

        -- 9. Counters of the whole database, for IDs that belong to no session.
        CREATE TABLE IF NOT EXISTS store_counters (
            name            TEXT PRIMARY KEY,
            next_value      INTEGER NOT NULL CHECK (next_value >= 1)
        );

        -- 10. Monotonic per-session, per-coordinator completed 2PC transaction history so
        --     delayed/replayed moves from the same coordinator can never overwrite a subsequent
        --     MovedOut or AbortedInbound tombstone, while independent coordinators keep their own
        --     tx_id sequences.
        CREATE TABLE IF NOT EXISTS session_move_tx_history (
            session_id      INTEGER NOT NULL CHECK (session_id >= 1),
            coordinator_id  TEXT NOT NULL DEFAULT '',
            tx_id           INTEGER NOT NULL CHECK (tx_id >= 1),
            outcome         TEXT NOT NULL CHECK (outcome IN ('Committed', 'Aborted', 'MovedOut')),
            recorded_at     INTEGER NOT NULL,
            PRIMARY KEY (session_id, coordinator_id, tx_id)
        );

        -- 11. Branch provenance metadata for entry-level branching and summary branches.
        CREATE TABLE IF NOT EXISTS branch_metadata (
            session_id          INTEGER NOT NULL,
            branch_id           INTEGER NOT NULL CHECK (branch_id >= 1),
            parent_branch_id    INTEGER CHECK (parent_branch_id IS NULL OR parent_branch_id >= 1),
            branch_of_entry_id  INTEGER CHECK (branch_of_entry_id IS NULL OR branch_of_entry_id >= 1),
            fork_trigger        TEXT,
            summary_text        TEXT,
            created_at          INTEGER NOT NULL,
            PRIMARY KEY (session_id, branch_id),
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
        );

        -- 12. Entry bookmark labels (named markers attached to transcript entries).
        CREATE TABLE IF NOT EXISTS entry_labels (
            session_id      INTEGER NOT NULL,
            branch_id       INTEGER NOT NULL CHECK (branch_id >= 1),
            entry_id        INTEGER NOT NULL CHECK (entry_id >= 1),
            label           TEXT NOT NULL,
            updated_at      INTEGER NOT NULL,
            PRIMARY KEY (session_id, branch_id, entry_id),
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_entry_labels_session_branch
            ON entry_labels (session_id, branch_id, label);

        -- 13. Durable in-place context-reset boundaries (`/clear`) preserving audit rows.
        CREATE TABLE IF NOT EXISTS context_reset_boundaries (
            seq             INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id      INTEGER NOT NULL,
            branch_id       INTEGER NOT NULL CHECK (branch_id >= 1),
            after_entry_id  INTEGER NOT NULL CHECK (after_entry_id >= 0),
            reason          TEXT NOT NULL,
            created_at      INTEGER NOT NULL,
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_context_reset_boundaries_branch
            ON context_reset_boundaries (session_id, branch_id, seq);

        -- 14. Persistent bounded cross-session prompt history (`CS-37`).
        CREATE TABLE IF NOT EXISTS prompt_history (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id      INTEGER,
            prompt_text     TEXT NOT NULL,
            created_at      INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_prompt_history_created
            ON prompt_history (created_at DESC, id DESC);

        -- 15. Compaction-surviving typed session notes (`SessionNote`).
        CREATE TABLE IF NOT EXISTS session_notes (
            session_id         INTEGER NOT NULL,
            note_id            TEXT NOT NULL,
            body               TEXT NOT NULL,
            created_at_unix_ms INTEGER NOT NULL CHECK (created_at_unix_ms >= 0),
            pinned             INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
            PRIMARY KEY (session_id, note_id),
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_session_notes_order
            ON session_notes (session_id, pinned DESC, created_at_unix_ms ASC, note_id ASC);

        -- 16. Durable named session checkpoints anchored at canonical transcript entries.
        CREATE TABLE IF NOT EXISTS session_checkpoints (
            session_id      INTEGER NOT NULL,
            branch_id       INTEGER NOT NULL CHECK (branch_id >= 1),
            name            TEXT NOT NULL,
            entry_id        INTEGER NOT NULL CHECK (entry_id >= 1),
            created_at      INTEGER NOT NULL,
            PRIMARY KEY (session_id, branch_id, name),
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_session_checkpoints_branch_entry
            ON session_checkpoints (session_id, branch_id, entry_id);

        -- 17. Tombstones of deleted sessions so deleted session IDs are never reused.
        CREATE TABLE IF NOT EXISTS deleted_sessions (
            session_id      INTEGER PRIMARY KEY CHECK (session_id >= 1),
            session_uuid    TEXT,
            deleted_at      INTEGER NOT NULL,
            was_moved_out   INTEGER NOT NULL DEFAULT 0 CHECK (was_moved_out IN (0, 1))
        );

        -- 18. Durable stale-move markers (`session moved --to <destination_label>`).
        --     Blocks in-place mutation of moved lineages and forces automatic fork on resume.
        CREATE TABLE IF NOT EXISTS session_stale_move_markers (
            session_id        INTEGER PRIMARY KEY,
            destination_label TEXT NOT NULL,
            marked_at_unix_ms INTEGER NOT NULL CHECK (marked_at_unix_ms >= 0),
            marked_revision   INTEGER NOT NULL CHECK (marked_revision >= 0),
            FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
        );

        COMMIT;",
    )
    .map_err(sqlite_err)?;

    run_idempotent_migrations(conn)?;
    Ok(())
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, SdkError> {
    let pragma = format!("PRAGMA table_info({table});");
    let mut stmt = conn.prepare(&pragma).map_err(sqlite_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(sqlite_err)?;
    let mut cols = HashSet::new();
    for row in rows {
        cols.insert(row.map_err(sqlite_err)?);
    }
    Ok(cols)
}

/// Apply idempotent `ALTER TABLE` schema migrations for pre-existing SQLite databases.
fn run_idempotent_migrations(conn: &Connection) -> Result<(), SdkError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(sqlite_err)?;
    let res = (|| -> Result<(), SdkError> {
        // Read under the write lock: another process can migrate the same database.
        let session_cols = table_columns(conn, "sessions")?;
        let receipt_cols = table_columns(conn, "injection_receipts")?;
        let blob_scope_cols = table_columns(conn, "blob_scopes")?;
        let outbox_cols = table_columns(conn, "retention_outbox")?;
        let move_state_cols = table_columns(conn, "session_move_node_state")?;
        let tx_history_cols = table_columns(conn, "session_move_tx_history")?;
        let deleted_sessions_cols = table_columns(conn, "deleted_sessions")?;
        let session_migrations: &[(&str, &str)] = &[
            (
                "move_tx_id",
                "ALTER TABLE sessions ADD COLUMN move_tx_id INTEGER CHECK (move_tx_id IS NULL OR move_tx_id >= 1);",
            ),
            (
                "next_run_id",
                "ALTER TABLE sessions ADD COLUMN next_run_id INTEGER NOT NULL DEFAULT 1 CHECK (next_run_id >= 1);",
            ),
            (
                "next_attempt_id",
                "ALTER TABLE sessions ADD COLUMN next_attempt_id INTEGER NOT NULL DEFAULT 1 CHECK (next_attempt_id >= 1);",
            ),
            (
                "next_batch_id",
                "ALTER TABLE sessions ADD COLUMN next_batch_id INTEGER NOT NULL DEFAULT 1 CHECK (next_batch_id >= 1);",
            ),
            (
                "next_trajectory_seq",
                "ALTER TABLE sessions ADD COLUMN next_trajectory_seq INTEGER NOT NULL DEFAULT 1 CHECK (next_trajectory_seq >= 1);",
            ),
            (
                "next_turn_id",
                "ALTER TABLE sessions ADD COLUMN next_turn_id INTEGER NOT NULL DEFAULT 1 CHECK (next_turn_id >= 1);",
            ),
            (
                "next_effect_id",
                "ALTER TABLE sessions ADD COLUMN next_effect_id INTEGER NOT NULL DEFAULT 1 CHECK (next_effect_id >= 1);",
            ),
            (
                "next_logical_call_id",
                "ALTER TABLE sessions ADD COLUMN next_logical_call_id INTEGER NOT NULL DEFAULT 1 CHECK (next_logical_call_id >= 1);",
            ),
            (
                "continuation_json",
                "ALTER TABLE sessions ADD COLUMN continuation_json TEXT;",
            ),
            (
                "parent_session_id",
                "ALTER TABLE sessions ADD COLUMN parent_session_id INTEGER CHECK (parent_session_id IS NULL OR parent_session_id >= 1);",
            ),
            (
                "fork_from_branch_id",
                "ALTER TABLE sessions ADD COLUMN fork_from_branch_id INTEGER CHECK (fork_from_branch_id IS NULL OR fork_from_branch_id >= 1);",
            ),
            (
                "fork_label",
                "ALTER TABLE sessions ADD COLUMN fork_label TEXT;",
            ),
            (
                "pinned",
                "ALTER TABLE sessions ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1));",
            ),
            (
                "session_uuid",
                "ALTER TABLE sessions ADD COLUMN session_uuid TEXT;",
            ),
            (
                "fork_from_entry_id",
                "ALTER TABLE sessions ADD COLUMN fork_from_entry_id INTEGER CHECK (fork_from_entry_id IS NULL OR fork_from_entry_id >= 1);",
            ),
            (
                "fork_trigger",
                "ALTER TABLE sessions ADD COLUMN fork_trigger TEXT;",
            ),
        ];

        for &(col, ddl) in session_migrations {
            if !session_cols.contains(col) {
                conn.execute_batch(ddl).map_err(sqlite_err)?;
            }
        }

        if !receipt_cols.contains("provider_effect_id") {
            conn.execute_batch(
                "ALTER TABLE injection_receipts ADD COLUMN provider_effect_id INTEGER;",
            )
            .map_err(sqlite_err)?;
        }

        // 0 means that the age of the blob in this scope is not known.
        if !blob_scope_cols.contains("stored_at") {
            conn.execute_batch(
                "ALTER TABLE blob_scopes ADD COLUMN stored_at INTEGER NOT NULL DEFAULT 0;",
            )
            .map_err(sqlite_err)?;
        }

        if !outbox_cols.contains("scope_json") {
            conn.execute_batch("ALTER TABLE retention_outbox ADD COLUMN scope_json TEXT;")
                .map_err(sqlite_err)?;
        }
        if !move_state_cols.contains("blob_scopes_json") {
            conn.execute_batch(
                "ALTER TABLE session_move_node_state ADD COLUMN blob_scopes_json TEXT;",
            )
            .map_err(sqlite_err)?;
        }
        if !move_state_cols.contains("coordinator_id") {
            conn.execute_batch(
                "ALTER TABLE session_move_node_state ADD COLUMN coordinator_id TEXT;",
            )
            .map_err(sqlite_err)?;
        }
        if !deleted_sessions_cols.contains("was_moved_out") {
            conn.execute_batch(
                "ALTER TABLE deleted_sessions ADD COLUMN was_moved_out INTEGER NOT NULL DEFAULT 0 CHECK (was_moved_out IN (0, 1));",
            )
            .map_err(sqlite_err)?;
        }
        if !tx_history_cols.contains("coordinator_id") {
            conn.execute_batch(
                "CREATE TABLE session_move_tx_history_v2 (
                     session_id      INTEGER NOT NULL CHECK (session_id >= 1),
                     coordinator_id  TEXT NOT NULL DEFAULT '',
                     tx_id           INTEGER NOT NULL CHECK (tx_id >= 1),
                     outcome         TEXT NOT NULL CHECK (outcome IN ('Committed', 'Aborted', 'MovedOut')),
                     recorded_at     INTEGER NOT NULL,
                     PRIMARY KEY (session_id, coordinator_id, tx_id)
                 );
                 INSERT INTO session_move_tx_history_v2 (session_id, coordinator_id, tx_id, outcome, recorded_at)
                     SELECT session_id, '', tx_id, outcome, recorded_at
                     FROM session_move_tx_history;
                 DROP TABLE session_move_tx_history;
                 ALTER TABLE session_move_tx_history_v2 RENAME TO session_move_tx_history;",
            )
            .map_err(sqlite_err)?;
        }
        // Records of older versions belong to the scope that their session still has. An older
        // version can write more of them later, so this runs at every start.
        conn.execute(
            "UPDATE retention_outbox
             SET scope_json = (
                 SELECT json_extract(header_json, '$.context_scope') FROM sessions
                 WHERE sessions.session_id = retention_outbox.session_id
             )
             WHERE scope_json IS NULL",
            [],
        )
        .map_err(sqlite_err)?;

        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_injection_receipts_provider_effect
                ON injection_receipts (session_id, provider_effect_id);
             CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_uuid
                ON sessions (session_uuid) WHERE session_uuid IS NOT NULL;",
        )
        .map_err(sqlite_err)?;

        // Backfill deterministic UUIDs for any legacy sessions missing `session_uuid`. An aborted
        // inbound move has given its UUID up, and another session can have it now.
        let missing_uuids: Vec<i64> = {
            let mut stmt = conn
                .prepare(
                    "SELECT session_id FROM sessions
                     WHERE session_uuid IS NULL AND move_state <> 'AbortedInbound'",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, i64>(0))
                .map_err(sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(sqlite_err)?
        };
        for sid_i64 in missing_uuids {
            let sid = SessionId::new(i64_to_u64(sid_i64, "session_id")?);
            let uuid = deterministic_session_uuid(sid);
            conn.execute(
                "UPDATE sessions SET session_uuid = ?1 WHERE session_id = ?2 AND session_uuid IS NULL",
                rusqlite::params![uuid, sid_i64],
            )
            .map_err(sqlite_err)?;
        }

        // Backfill `sessions.move_tx_id` for legacy DBs mid-2PC move from `session_move_node_state`.
        conn.execute(
            "UPDATE sessions
             SET move_tx_id = (
                 SELECT m.active_tx_id
                 FROM session_move_node_state m
                 WHERE m.session_id = sessions.session_id
             )
             WHERE move_tx_id IS NULL
               AND move_state IN ('PreparingMove', 'PreparedInbound', 'MovedOut', 'AbortedInbound')
               AND EXISTS (
                   SELECT 1 FROM session_move_node_state m
                   WHERE m.session_id = sessions.session_id AND m.active_tx_id IS NOT NULL
               )",
            [],
        )
        .map_err(sqlite_err)?;

        Ok(())
    })();

    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;").map_err(sqlite_err)?;
            Ok(())
        }
        Err(error) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the migration error is returned; the store then drops the connection, which rolls back any transaction still open"
            )]
            let _ = conn.execute_batch("ROLLBACK;");
            Err(error)
        }
    }
}

/// Canonical session scope key for blob authorization (`"session:<id>"`).
pub fn session_blob_scope(session_id: SessionId) -> String {
    format!("session:{}", session_id.as_u64())
}

/// Derive a deterministic canonical lowercase hyphenated RFC-4122-style UUID for `session_id`
/// so pre-existing migrated sessions and freshly created sessions always carry a unique UUID.
pub fn deterministic_session_uuid(session_id: SessionId) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-session-uuid-v1:");
    hasher.update(session_id.as_u64().to_be_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    for (slot, byte) in bytes.iter_mut().zip(digest.iter().copied()) {
        *slot = byte;
    }
    // Set RFC-4122 version 5 (0b0101) and variant (0b10xx).
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

/// Validate and normalize a canonical 36-character hyphenated UUID (`8-4-4-4-12` hex).
pub(crate) fn validate_session_uuid(raw: &str) -> Result<String, SdkError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let bytes = trimmed.as_bytes();
    let valid_len = bytes.len() == 36;
    let valid_hyphens = valid_len
        && bytes.get(8) == Some(&b'-')
        && bytes.get(13) == Some(&b'-')
        && bytes.get(18) == Some(&b'-')
        && bytes.get(23) == Some(&b'-');
    let valid_hex = valid_hyphens
        && bytes
            .iter()
            .enumerate()
            .all(|(idx, &byte)| matches!(idx, 8 | 13 | 18 | 23) || byte.is_ascii_hexdigit());
    if !valid_hex {
        return Err(SdkError::InvalidArgument(format!(
            "invalid session UUID `{raw}`; expected canonical 8-4-4-4-12 hex format"
        )));
    }
    Ok(trimmed)
}

/// Canonical execution context scope key for scoped blobs & receipt authorization.
pub fn context_blob_scope(scope: &ExecutionContextScope) -> String {
    format!("{CONTEXT_BLOB_SCOPE_PREFIX}{}", scope.scope_key())
}

/// Build the canonical content-addressed [`BlobRef`] (`blob:sha256:<hex>`).
pub fn blob_ref_for_digest(digest: &ContentDigest) -> Result<BlobRef, SdkError> {
    BlobRef::new(format!("blob:sha256:{}", digest.as_hex())).map_err(SdkError::from)
}

/// Extract and validate the lowercase 64-char SHA-256 hex digest from a canonical [`BlobRef`].
pub(crate) fn sha256_hex_from_blob_ref(blob_ref: &BlobRef) -> Result<String, SdkError> {
    let raw = blob_ref.as_str();
    let hex_part = raw.strip_prefix("blob:sha256:").ok_or_else(|| {
        SdkError::InvalidArgument(format!(
            "blob_ref `{raw}` must use canonical `blob:sha256:<hex>` format"
        ))
    })?;
    let digest = ContentDigest::from_hex(hex_part)?;
    Ok(digest.as_hex().to_owned())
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
            | (
                DeliveryState::Submitted,
                DeliveryState::Acknowledged
                    | DeliveryState::NotDelivered
                    | DeliveryState::DeliveryUnknown
            )
            | (
                DeliveryState::Acknowledged,
                DeliveryState::CanonicallyAdopted
            )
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
        SdkError::InvalidArgument(format!(
            "field `{field}` value {value} exceeds SQLite i64::MAX"
        ))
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
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed by name to `map_err`, which hands over the error by value"
)]
pub(crate) fn sqlite_err(err: rusqlite::Error) -> SdkError {
    SdkError::Internal(format!("sqlite error: {err}"))
}
