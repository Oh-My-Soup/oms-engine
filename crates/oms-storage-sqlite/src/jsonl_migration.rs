//! Legacy `oh-my-soup` JSONL v3 session importer and versioned OMS v2 JSONL v4
//! interchange exporter/importer (RFC-0001 v5 §4.4 Slot 4, §7 Phase 2, §8.2).
//!
//! # Architectural Invariants
//! - **Format Separation (RFC-0001 §8.2)**: Never reuses legacy JSONL `v3` for OMS v2 state.
//!   `import_jsonl_v3` strictly accepts `version == 3`, while `export_jsonl_v4` / `import_jsonl_v4`
//!   exclusively use the distinct `{"type":"oms_session_v4","schema_version":4,...}` envelope.
//! - **All-or-Nothing Atomic Fenced Transactions**: All JSONL lines, versions, digests, and
//!   `(id, parentId)` / `(seq, parent_seq)` DAG invariants are validated *before* writing any rows,
//!   and the entire import executes inside a single `BEGIN IMMEDIATE` transaction so rejected
//!   inputs leave zero partial database rows.
//! - **Active-Branch Projection**: Honors the optional fixed-width 256-byte line-1 `title` slot,
//!   subsequent `title_change` overrides, `activeLeafId` on off-branch bookkeeping entries
//!   (`model_usage`, `custom`, etc.), `reset_boundary`, latest readable `compaction` summary +
//!   `firstKeptEntryId`, and 1:1 `toolCall <-> toolResult` canonical pairing (`parent_seq < seq`).

mod error;
mod json_fields;
mod timestamp;
mod title_slot;
mod v3_document;
mod v3_import;
mod v3_projection;
mod v4_export;
mod v4_format;
mod v4_import;
mod v4_session_id;

pub use error::JsonlMigrationError;
pub use title_slot::{JSONL_V3_TITLE_SLOT_BYTES, format_v3_title_slot};
pub use v3_import::V3ImportReport;
pub use v4_format::{JSONL_V4_HEADER_TYPE, JSONL_V4_SCHEMA_VERSION};
pub(crate) use v4_format::{ParsedV4Document, parse_and_validate_v4_with_external_blobs};
pub(crate) use v4_import::UsedSessionId;
