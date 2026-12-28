//! `oms-storage-sqlite` — SQLite WAL fenced transactional storage backend for OMS v2
//! (RFC-0001 §2.1, §4.4 Slot 4, §7 Phase 2, §8.2, Scenarios 4 & 10).
//!
//! # Guarantees
//! - `#![forbid(unsafe_code)]`
//! - SQLite WAL durability (`PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;`).
//! - Strictly separated histories (`execution_journal` vs `canonical_transcript`), atomic
//!   `retention_outbox`, `injection_receipts` enforcing RFC-0001 §2.2 rule 6 delivery invariants,
//!   and scope-authorized content-addressed `blobs`.
//! - Every mutation executes an atomic Fenced CAS inside `BEGIN IMMEDIATE` verifying
//!   `lease_valid == 1 && lease_holder == writer_id && lease_epoch == expected_lease_epoch && move_state == 'Active' && revision == expected_rev`.
//!   Acknowledging a retention record checks all of this except the revision, because deliveries
//!   run beside the turns. Erasing a memory scope is authorized by the user: it advances the
//!   lease epoch of every session in the scope, which fences off their writers.
//! - A blob is collected only if it is older than a day and no record of its session names it.
//! - Engine IDs come from a counter in the database, and every session keeps counters of its other
//!   IDs, so an ID is never used twice.
//! - Atomic legacy `oh-my-soup` JSONL v3 session importer (`SqliteSessionStore::import_jsonl_v3`)
//!   and lossless versioned JSONL v4 interchange exporter/importer
//!   (`SqliteSessionStore::export_jsonl_v4` / `SqliteSessionStore::import_jsonl_v4`).

#![forbid(unsafe_code)]

mod jsonl_migration;
pub mod move_2pc;
mod schema;
mod session_rows;
mod store;
mod transcript_arena;

pub use jsonl_migration::{
    JSONL_V3_TITLE_SLOT_BYTES, JSONL_V4_HEADER_TYPE, JSONL_V4_SCHEMA_VERSION, JsonlMigrationError,
    V3ImportReport, format_v3_title_slot,
};
pub use move_2pc::{
    CompletedSessionMoveReport, CoordinatorTxRecord, MoveRecoveryOutcome, PreparedDestMove,
    PreparedSourceMove, SessionMoveBlob, SessionMoveBundle, SessionMoveError,
    SessionMoveReceiptRecord, TwoPhaseMoveCoordinator, abort_two_phase_move, commit_dest_move_in,
    execute_two_phase_session_move, finalize_source_moved_out, prepare_dest_move_in,
    prepare_source_move_out, recover_two_phase_session_move,
};
pub use oms_move_kernel::{
    CoordinatorDecision, MoveKernelError, MoveTxId, NodeId, NodeMoveMode, PayloadDigest256,
};
pub use schema::{
    MoveState, UNSCOPED_BLOB_SCOPE, blob_ref_for_digest, context_blob_scope,
    deterministic_session_uuid, session_blob_scope,
};
pub use store::{
    BlobCollection, BranchMetadata, BranchSummary, DEFAULT_BLOB_GRACE_PERIOD_MS,
    DEFAULT_MAX_PROMPT_HISTORY_ROWS, DeletedSessionReport, EffectStepCommit, EntryLabel,
    GarbageCollectOptions, GarbageCollectReport, GroupedExchangeCommit,
    HARD_MAX_PROMPT_HISTORY_ROWS, MAX_ARCHIVE_COMPRESSED_BYTES, MAX_ARCHIVE_ENTRIES,
    MAX_ARCHIVE_MEMBER_BYTES, MAX_ARCHIVE_UNCOMPRESSED_BYTES, MAX_PROMPT_HISTORY_ENTRY_BYTES,
    MAX_SESSION_LABEL_BYTES, MAX_STALE_MOVE_LABEL_BYTES, MemoryErasure, ProjectMoveReport,
    PromptHistoryEntry, ReceiptDeliveryUpdate, ResetBoundary, SESSION_ARCHIVE_VERSION,
    STALE_MOVE_FORK_TRIGGER, ScopedRetentionRecord, SessionArchiveFormat, SessionArchiveManifest,
    SessionForkDetails, SessionForkLineage, SessionIdCounters, SessionListItem, SessionPackReport,
    SessionRefCandidate, SessionRefError, SessionSummary, SessionUnpackReport, SqliteSessionStore,
    StaleMoveMarker, StaleMoveResumeOutcome, StoredCheckpoint, StoredInjectionReceipt,
    StoredReplayAttachment, StoredSessionLeaseStatus, assign_atomic_exchange_groups,
    canonicalize_project_root, is_mode_gate_key,
};
pub use transcript_arena::TranscriptArenaRow;
