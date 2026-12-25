//! The session snapshot that a move carries between nodes, and its digest.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use oms_contracts::{
    BlobRef, BranchId, ContentDigest, EffectId, ExecutionContextScope, InjectionReceipt,
    JournalEntry, LeaseEpoch, RetentionRecord, SessionHeader, SessionId, SessionNote,
};
use oms_move_kernel::PayloadDigest256;
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::error::SessionMoveError;
use crate::{
    schema::{UNSCOPED_BLOB_SCOPE, blob_ref_for_digest},
    store::{SessionIdCounters, StoredReplayAttachment},
    transcript_arena::TranscriptArenaRow,
};

/// Domain separation prefix for 256-bit canonical session move snapshot digests.
const SESSION_MOVE_SNAPSHOT_DOMAIN: &[u8] = b"OMS-2PC-SESSION-SNAPSHOT-V4\0";

/// Domain prefixes of digests that older builds may have left in a database.
const SNAPSHOT_DOMAIN_V1: &[u8] = b"OMS-2PC-SESSION-SNAPSHOT-V1\0";
const SNAPSHOT_DOMAIN_V2: &[u8] = b"OMS-2PC-SESSION-SNAPSHOT-V2\0";
const SNAPSHOT_DOMAIN_V3: &[u8] = b"OMS-2PC-SESSION-SNAPSHOT-V3\0";

/// Which snapshot digest to compute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum SnapshotVersion {
    /// Does not cover the `provider_effect_id` of injection receipts.
    V1,
    /// Does not cover replay attachments, ID counters and the scopes of retention records.
    V2,
    /// Does not cover compaction-surviving session notes.
    V3,
    /// Covers every field of the bundle, including each blob's intrinsic scope grants and
    /// compaction-surviving session notes.
    V4,
}

impl SnapshotVersion {
    /// The version that this build writes.
    pub(super) const CURRENT: Self = Self::V4;
    /// Versions that only serve to recognize moves that an older build started.
    pub(super) const OUTDATED: [Self; 3] = [Self::V1, Self::V2, Self::V3];
}

/// Per-blob intrinsic scope grants carried by a frozen source snapshot or staged destination bundle.
pub(super) type BlobScopeGrants = BTreeMap<String, BTreeSet<String>>;

/// Extract canonical deduplicated per-blob scope grants from a bundle's blobs.
pub(super) fn blob_scope_grants_from_blobs(blobs: &[SessionMoveBlob]) -> BlobScopeGrants {
    let mut grants = BlobScopeGrants::new();
    for blob in blobs {
        let scopes = grants.entry(blob.blob_ref.as_str().to_owned()).or_default();
        for scope in &blob.scopes {
            scopes.insert(scope.clone());
        }
    }
    grants
}

/// Content-addressed scoped blob carried inside a [`SessionMoveBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMoveBlob {
    pub blob_ref: BlobRef,
    pub sha256_hex: String,
    pub scopes: Vec<String>,
    pub bytes: Vec<u8>,
}

/// Complete durable injection receipt row carried inside a [`SessionMoveBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMoveReceiptRecord {
    pub branch_id: BranchId,
    pub receipt: InjectionReceipt,
    pub erased: bool,
    pub erased_at_unix_ms: Option<u64>,
    /// Provider call that the receipt belongs to. Bundles from older builds do not have it.
    #[serde(default)]
    pub provider_effect_id: Option<EffectId>,
}

/// Complete, deterministically serializable & SHA-256 hashed authoritative session snapshot
/// exported by [`prepare_source_move_out`] and verified by [`prepare_dest_move_in`].
///
/// [`prepare_source_move_out`]: super::prepare_source_move_out
/// [`prepare_dest_move_in`]: super::prepare_dest_move_in
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionMoveBundle {
    pub tx_id: u64,
    pub source_node_id: u64,
    pub dest_node_id: u64,
    pub source_pre_prepare_epoch: u64,
    pub header: SessionHeader,
    pub title: Option<String>,
    pub transcript_arena: Vec<TranscriptArenaRow>,
    pub execution_journal: Vec<JournalEntry>,
    pub injection_receipts: Vec<SessionMoveReceiptRecord>,
    pub retention_outbox: Vec<RetentionRecord>,
    pub blobs: Vec<SessionMoveBlob>,
    /// Bundles from older builds do not have this field and the next two.
    #[serde(default)]
    pub replay_attachments: Vec<StoredReplayAttachment>,
    #[serde(default)]
    pub id_counters: Option<SessionIdCounters>,
    /// Scope of each record in `retention_outbox`, by its idempotency key.
    #[serde(default)]
    pub retention_scopes: BTreeMap<String, ExecutionContextScope>,
    /// Compaction-surviving session notes attached to this session.
    #[serde(default)]
    pub session_notes: Vec<SessionNote>,
    pub snapshot_digest_bytes: [u8; 32],
    pub snapshot_digest_hex: String,
}

impl SessionMoveBundle {
    /// Return the 256-bit Verus kernel [`PayloadDigest256`] recorded when the source snapshot froze.
    pub const fn snapshot_digest(&self) -> PayloadDigest256 {
        PayloadDigest256::new(self.snapshot_digest_bytes)
    }

    /// Deterministically recompute the canonical 256-bit SHA-256 digest over this bundle's
    /// complete logical state (`header`, `title`, `transcript_arena`, `execution_journal`,
    /// `injection_receipts`, `retention_outbox` with `retention_scopes`, `blobs`,
    /// `replay_attachments`, `id_counters`, and `session_notes`).
    pub fn compute_canonical_digest(&self) -> Result<PayloadDigest256, SessionMoveError> {
        self.compute_digest(SnapshotVersion::CURRENT)
    }

    /// Return whether `digest` is what an older build computes for this bundle.
    pub(super) fn has_outdated_digest(
        &self,
        digest: &PayloadDigest256,
    ) -> Result<bool, SessionMoveError> {
        for version in SnapshotVersion::OUTDATED {
            if self.compute_digest(version)? == *digest {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn compute_digest(
        &self,
        version: SnapshotVersion,
    ) -> Result<PayloadDigest256, SessionMoveError> {
        compute_canonical_snapshot_digest(
            version,
            &self.header,
            self.title.as_deref(),
            &self.transcript_arena,
            &self.execution_journal,
            &self.injection_receipts,
            &self.retention_outbox,
            &self.blobs,
            &self.replay_attachments,
            self.id_counters,
            &self.retention_scopes,
            &self.session_notes,
        )
    }
}

/// Output of Phase 1a ([`prepare_source_move_out`](super::prepare_source_move_out)).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreparedSourceMove {
    pub tx_id: u64,
    pub session_id: SessionId,
    pub source_node_id: u64,
    pub dest_node_id: u64,
    pub frozen_revision: u64,
    pub source_lease_epoch: LeaseEpoch,
    pub snapshot_digest_bytes: [u8; 32],
    pub snapshot_digest_hex: String,
    pub bundle: SessionMoveBundle,
}

impl PreparedSourceMove {
    pub const fn snapshot_digest(&self) -> PayloadDigest256 {
        PayloadDigest256::new(self.snapshot_digest_bytes)
    }
}

/// Output of Phase 1b ([`prepare_dest_move_in`](super::prepare_dest_move_in)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedDestMove {
    pub tx_id: u64,
    pub session_id: SessionId,
    pub source_node_id: u64,
    pub dest_node_id: u64,
    pub staged_revision: u64,
    pub dest_lease_epoch: LeaseEpoch,
    pub snapshot_digest_bytes: [u8; 32],
    pub snapshot_digest_hex: String,
}

impl PreparedDestMove {
    pub const fn snapshot_digest(&self) -> PayloadDigest256 {
        PayloadDigest256::new(self.snapshot_digest_bytes)
    }
}

pub(super) fn verify_bundle_blob_integrity(
    blob: &SessionMoveBlob,
    sess_scope: &str,
    ctx_scope: &str,
) -> Result<(), SessionMoveError> {
    if blob.scopes.is_empty() {
        return Err(SessionMoveError::InvalidBundle(format!(
            "blob `{}` has empty scopes list",
            blob.blob_ref
        )));
    }
    for scope in &blob.scopes {
        if scope != sess_scope && scope != ctx_scope && scope != UNSCOPED_BLOB_SCOPE {
            return Err(SessionMoveError::InvalidBundle(format!(
                "blob `{}` carries unauthorized scope `{scope}`",
                blob.blob_ref
            )));
        }
    }

    let digest = ContentDigest::sha256_of(&blob.bytes);
    if digest.as_hex() != blob.sha256_hex {
        return Err(SessionMoveError::DigestMismatch {
            context: format!("bundle blob `{}` bytes", blob.blob_ref),
            expected: blob.sha256_hex.clone(),
            actual: digest.as_hex().to_owned(),
        });
    }
    let canonical_ref = blob_ref_for_digest(&digest)?;
    if canonical_ref != blob.blob_ref {
        return Err(SessionMoveError::DigestMismatch {
            context: format!("bundle blob_ref `{}`", blob.blob_ref),
            expected: canonical_ref.as_str().to_owned(),
            actual: blob.blob_ref.as_str().to_owned(),
        });
    }
    Ok(())
}

pub(super) fn parse_and_verify_declared_bundle_digest(
    bundle: &SessionMoveBundle,
) -> Result<PayloadDigest256, SessionMoveError> {
    let hex_bytes = decode_digest_hex_32(&bundle.snapshot_digest_hex)?;
    if hex_bytes != bundle.snapshot_digest_bytes {
        return Err(SessionMoveError::DigestMismatch {
            context: "bundle snapshot_digest_bytes vs snapshot_digest_hex".to_owned(),
            expected: hex::encode(bundle.snapshot_digest_bytes),
            actual: bundle.snapshot_digest_hex.clone(),
        });
    }
    Ok(PayloadDigest256::new(bundle.snapshot_digest_bytes))
}

pub(super) fn decode_digest_hex_32(hex_str: &str) -> Result<[u8; 32], SessionMoveError> {
    let raw = hex::decode(hex_str).map_err(|error| {
        SessionMoveError::InvalidBundle(format!("invalid 64-char SHA-256 hex `{hex_str}`: {error}"))
    })?;
    raw.try_into().map_err(|raw: Vec<u8>| {
        SessionMoveError::InvalidBundle(format!(
            "invalid SHA-256 digest length in `{hex_str}`: expected 32 bytes, found {}",
            raw.len()
        ))
    })
}

/// Compute a deterministic, domain-separated 256-bit SHA-256 digest over the complete logical
/// session snapshot (invariant to per-node lease holder/epoch mutations and physical SQLite
/// rowid offsets when importing alongside existing sessions).
#[expect(
    clippy::too_many_arguments,
    reason = "each argument after the version is one part of the session snapshot"
)]
pub(super) fn compute_canonical_snapshot_digest(
    version: SnapshotVersion,
    header: &SessionHeader,
    title: Option<&str>,
    transcript_arena: &[TranscriptArenaRow],
    execution_journal: &[JournalEntry],
    injection_receipts: &[SessionMoveReceiptRecord],
    retention_outbox: &[RetentionRecord],
    blobs: &[SessionMoveBlob],
    replay_attachments: &[StoredReplayAttachment],
    id_counters: Option<SessionIdCounters>,
    retention_scopes: &BTreeMap<String, ExecutionContextScope>,
    session_notes: &[SessionNote],
) -> Result<PayloadDigest256, SessionMoveError> {
    let mut hasher = Sha256::new();
    hasher.update(match version {
        SnapshotVersion::V1 => SNAPSHOT_DOMAIN_V1,
        SnapshotVersion::V2 => SNAPSHOT_DOMAIN_V2,
        SnapshotVersion::V3 => SNAPSHOT_DOMAIN_V3,
        SnapshotVersion::V4 => SESSION_MOVE_SNAPSHOT_DOMAIN,
    });

    // 1. Authoritative logical session metadata (excluding volatile per-node lease fields).
    hash_u64(&mut hasher, header.session_id.as_u64());
    hash_u64(&mut hasher, header.active_branch_id.as_u64());
    hash_u64(&mut hasher, header.revision);
    hash_canonical_value(
        &mut hasher,
        &serde_json::to_value(&header.context_scope).map_err(|error| json_err(&error))?,
    );
    hash_bytes(&mut hasher, header.schema_version.to_string().as_bytes());
    hash_u64(&mut hasher, header.created_at_unix_ms);
    match title {
        Some(text) => {
            hasher.update([1u8]);
            hash_bytes(&mut hasher, text.as_bytes());
        }
        None => hasher.update([0u8]),
    }

    // 2. Canonical transcript arena DAG (using session-relative ordinal parent index + full payload).
    let mut seq_to_ordinal: HashMap<u64, u64> = HashMap::with_capacity(transcript_arena.len());
    hash_u64(&mut hasher, transcript_arena.len() as u64);
    for (idx, row) in transcript_arena.iter().enumerate() {
        let ordinal = idx as u64;
        let parent_ordinal = match row.parent_seq {
            Some(ps) => Some(*seq_to_ordinal.get(&ps).ok_or_else(|| {
                SessionMoveError::InvalidBundle(format!(
                    "arena row seq {} references unknown/non-preceding parent_seq {ps}",
                    row.seq
                ))
            })?),
            None => None,
        };
        seq_to_ordinal.insert(row.seq, ordinal);

        hash_u64(&mut hasher, ordinal);
        hash_opt_u64(&mut hasher, parent_ordinal);
        hash_u64(&mut hasher, row.branch_id.as_u64());
        hash_u64(&mut hasher, row.entry_id);
        hash_opt_u64(&mut hasher, row.parent_entry_id);
        hash_u64(&mut hasher, row.created_at_unix_ms);
        hash_canonical_value(
            &mut hasher,
            &serde_json::to_value(&row.message).map_err(|error| json_err(&error))?,
        );
    }

    // 3. Execution journal rows (sorted by `journal_seq ASC`).
    let mut sorted_journal: Vec<&JournalEntry> = execution_journal.iter().collect();
    sorted_journal.sort_by_key(|entry| entry.journal_seq);
    hash_u64(&mut hasher, sorted_journal.len() as u64);
    for entry in sorted_journal {
        hash_canonical_value(
            &mut hasher,
            &serde_json::to_value(entry).map_err(|error| json_err(&error))?,
        );
    }

    // 4. Injection receipts (sorted by `(branch_id, ordering_key, injection_id)`).
    let mut sorted_receipts: Vec<&SessionMoveReceiptRecord> = injection_receipts.iter().collect();
    sorted_receipts.sort_by(|left, right| {
        left.branch_id
            .as_u64()
            .cmp(&right.branch_id.as_u64())
            .then_with(|| left.receipt.ordering_key.cmp(&right.receipt.ordering_key))
            .then_with(|| left.receipt.injection_id.cmp(&right.receipt.injection_id))
    });
    hash_u64(&mut hasher, sorted_receipts.len() as u64);
    for rec in sorted_receipts {
        hash_u64(&mut hasher, rec.branch_id.as_u64());
        hasher.update([u8::from(rec.erased)]);
        hash_opt_u64(&mut hasher, rec.erased_at_unix_ms);
        if version >= SnapshotVersion::V2 {
            hash_opt_u64(&mut hasher, rec.provider_effect_id.map(EffectId::as_u64));
        }
        hash_canonical_value(
            &mut hasher,
            &serde_json::to_value(&rec.receipt).map_err(|error| json_err(&error))?,
        );
    }

    // 5. Retention outbox records (sorted by `idempotency_key`).
    let mut sorted_retention: Vec<&RetentionRecord> = retention_outbox.iter().collect();
    sorted_retention.sort_by(|left, right| {
        left.idempotency_key
            .as_str()
            .cmp(right.idempotency_key.as_str())
    });
    hash_u64(&mut hasher, sorted_retention.len() as u64);
    for rec in sorted_retention {
        hash_canonical_value(
            &mut hasher,
            &serde_json::to_value(rec).map_err(|error| json_err(&error))?,
        );
    }

    // 6. Content-addressed scoped blobs (sorted by `blob_ref`, hashing metadata, intrinsic scope
    //    grants, and raw bytes). Ambient cross-session `blob_scopes` rows added by unrelated
    //    sessions are filtered out when recomputing from staged/frozen SQLite state, so mutating a
    //    bundle's carried scopes always invalidates the digest.
    let mut sorted_blobs: Vec<&SessionMoveBlob> = blobs.iter().collect();
    sorted_blobs.sort_by(|left, right| left.blob_ref.as_str().cmp(right.blob_ref.as_str()));
    hash_u64(&mut hasher, sorted_blobs.len() as u64);
    for blob in sorted_blobs {
        hash_bytes(&mut hasher, blob.blob_ref.as_str().as_bytes());
        hash_bytes(&mut hasher, blob.sha256_hex.as_bytes());
        let mut scopes: Vec<&str> = blob.scopes.iter().map(String::as_str).collect();
        scopes.sort_unstable();
        scopes.dedup();
        hash_u64(&mut hasher, scopes.len() as u64);
        for scope in scopes {
            hash_bytes(&mut hasher, scope.as_bytes());
        }
        hash_bytes(&mut hasher, &blob.bytes);
    }

    // 7. Replay attachments (in commit order), ID counters and scopes of retention records.
    if version >= SnapshotVersion::V3 {
        hash_u64(&mut hasher, replay_attachments.len() as u64);
        for stored in replay_attachments {
            hash_canonical_value(
                &mut hasher,
                &serde_json::to_value(stored).map_err(|error| json_err(&error))?,
            );
        }
        hash_canonical_value(
            &mut hasher,
            &serde_json::to_value(id_counters).map_err(|error| json_err(&error))?,
        );
        hash_canonical_value(
            &mut hasher,
            &serde_json::to_value(retention_scopes).map_err(|error| json_err(&error))?,
        );
    }

    // 8. Compaction-surviving session notes (sorted deterministically by note ID).
    if version >= SnapshotVersion::V4 {
        let mut sorted_notes: Vec<&SessionNote> = session_notes.iter().collect();
        sorted_notes.sort_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
        hash_u64(&mut hasher, sorted_notes.len() as u64);
        for note in sorted_notes {
            hash_bytes(&mut hasher, note.id.as_str().as_bytes());
            hash_bytes(&mut hasher, note.body.as_bytes());
            hash_u64(&mut hasher, note.created_at_unix_ms);
            hasher.update([u8::from(note.pinned)]);
        }
    }

    let digest_arr: [u8; 32] = hasher.finalize().into();
    Ok(PayloadDigest256::new(digest_arr))
}

fn json_err(err: &serde_json::Error) -> SessionMoveError {
    SessionMoveError::Storage(SdkError::Internal(format!(
        "canonical snapshot JSON serialization failed: {err}"
    )))
}

fn hash_u64(hasher: &mut Sha256, val: u64) {
    hasher.update(val.to_be_bytes());
}

fn hash_opt_u64(hasher: &mut Sha256, val: Option<u64>) {
    match val {
        Some(number) => {
            hasher.update([1u8]);
            hash_u64(hasher, number);
        }
        None => hasher.update([0u8]),
    }
}

fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hash_u64(hasher, bytes.len() as u64);
    hasher.update(bytes);
}

fn hash_canonical_value(hasher: &mut Sha256, val: &Value) {
    match val {
        Value::Null => hasher.update([0x00]),
        Value::Bool(false) => hasher.update([0x01]),
        Value::Bool(true) => hasher.update([0x02]),
        Value::Number(n) => {
            hasher.update([0x03]);
            hash_bytes(hasher, n.to_string().as_bytes());
        }
        Value::String(text) => {
            hasher.update([0x04]);
            hash_bytes(hasher, text.as_bytes());
        }
        Value::Array(arr) => {
            hasher.update([0x05]);
            hash_u64(hasher, arr.len() as u64);
            for item in arr {
                hash_canonical_value(hasher, item);
            }
        }
        Value::Object(map) => {
            hasher.update([0x06]);
            let sorted: BTreeMap<&str, &Value> = map
                .iter()
                .map(|(key, value)| (key.as_str(), value))
                .collect();
            hash_u64(hasher, sorted.len() as u64);
            for (key, value) in sorted {
                hash_bytes(hasher, key.as_bytes());
                hash_canonical_value(hasher, value);
            }
        }
    }
}
