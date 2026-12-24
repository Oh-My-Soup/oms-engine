//! Portable single-file session archive transfer (`pack` / `unpack`) and lease status
//! inspection (`lease`, `[P1-02]`).
//!
//! Archive format (gzip-compressed deterministic tar):
//! - `manifest.json` — SHA-256 manifest covering `session.jsonl` and every `blobs/<sha256>`
//! - `session.jsonl` — lossless OMS v2 JSONL v4 export
//! - `blobs/<sha256>` — every scoped blob referenced by the session
//!
//! Enforces strict bounded decompression (`CS-37`) via `Read::take(limit + 1)` on both the
//! decompressed tar stream AND each member, rejecting zip bombs, path traversal, symlinks,
//! duplicate members, and SHA-256 mismatches fail-closed before touching SQLite.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Cursor, Read},
    path::Path,
};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use oms_contracts::{
    ContentDigest, EngineId, ExecutionContextScope, LeaseEpoch, SessionHeader, SessionId,
};
use oms_platform_user::private;
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use tar::{Archive, Builder, EntryType, Header};

use super::SqliteSessionStore;
use crate::{
    schema::{
        MoveState, UNSCOPED_BLOB_SCOPE, compute_sha256_hex, context_blob_scope,
        deterministic_session_uuid, i64_to_u64, now_unix_ms, session_blob_scope, sqlite_err,
        u64_to_i64,
    },
    session_rows::{collect_scope_blob_refs, load_blob_in_scopes},
};

/// Archive format version emitted by `pack_session_archive` and accepted by `unpack_session_archive`.
pub const SESSION_ARCHIVE_VERSION: u32 = 1;

/// Maximum compressed archive input size accepted by `unpack_session_archive` (128 MiB, `CS-37`).
pub const MAX_ARCHIVE_COMPRESSED_BYTES: usize = 128 * 1024 * 1024;

/// Maximum decompressed tar stream size permitted during `unpack_session_archive` (256 MiB, `CS-37`).
pub const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum single tar member size permitted during `unpack_session_archive` (64 MiB, `CS-37`).
pub const MAX_ARCHIVE_MEMBER_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum tar entries permitted in one session archive (`CS-37`).
pub const MAX_ARCHIVE_ENTRIES: usize = 4_096;

const MANIFEST_MEMBER: &str = "manifest.json";
const SESSION_JSONL_MEMBER: &str = "session.jsonl";
const BLOBS_PREFIX: &str = "blobs/";

/// Verified SHA-256 manifest stored as `manifest.json` inside a portable session archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionArchiveManifest {
    pub archive_version: u32,
    pub session_id: SessionId,
    pub session_uuid: String,
    pub context_scope: ExecutionContextScope,
    pub jsonl_v4_sha256: String,
    pub jsonl_v4_bytes: u64,
    /// Map of `<64-hex-sha256> -> byte_len` for every `blobs/<sha256>` member in the archive.
    pub blob_digests: BTreeMap<String, u64>,
    pub total_uncompressed_bytes: u64,
    pub created_at_unix_ms: u64,
}

/// Summary report returned by [`SqliteSessionStore::pack_session_archive`] and
/// [`SqliteSessionStore::pack_session_to_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPackReport {
    pub session_id: SessionId,
    pub session_uuid: String,
    pub compressed_bytes: usize,
    pub uncompressed_bytes: u64,
    pub blob_count: usize,
    pub manifest_sha256: String,
    pub jsonl_v4_sha256: String,
}

/// Summary report returned by [`SqliteSessionStore::unpack_session_archive`] and
/// [`SqliteSessionStore::unpack_session_from_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionUnpackReport {
    pub session_id: SessionId,
    pub session_uuid: String,
    pub active_branch_id: u64,
    pub revision: u64,
    pub verified_blob_count: usize,
    pub jsonl_v4_sha256: String,
    pub context_scope: ExecutionContextScope,
}

/// Read-only stored lease status snapshot returned by [`SqliteSessionStore::inspect_session_lease`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSessionLeaseStatus {
    pub session_id: SessionId,
    pub session_uuid: String,
    pub lease_holder: EngineId,
    pub lease_epoch: LeaseEpoch,
    pub lease_valid: bool,
    pub move_state: MoveState,
    pub revision: u64,
    pub updated_at_unix_ms: u64,
}

impl SqliteSessionStore {
    /// Pack `session_id` into a verified portable single-file gzip-tar archive containing
    /// `manifest.json`, `session.jsonl` (JSONL v4), and all scoped `blobs/<sha256>`.
    pub fn pack_session_archive(
        &self,
        session_id: SessionId,
    ) -> Result<(Vec<u8>, SessionPackReport), SdkError> {
        let jsonl_v4 = self.export_jsonl_v4(session_id)?;
        let jsonl_bytes = jsonl_v4.as_bytes();
        let jsonl_v4_sha256 = compute_sha256_hex(jsonl_bytes);

        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let (header, session_uuid, blobs): (SessionHeader, String, Vec<(String, Vec<u8>)>) = {
            let mut conn = self.lock_conn()?;
            let tx = conn.transaction().map_err(sqlite_err)?;
            let row: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT header_json, session_uuid FROM sessions WHERE session_id = ?1",
                    params![sid_i64],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(sqlite_err)?;
            let (header_json, uuid_opt) =
                row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
            let header: SessionHeader = serde_json::from_str(&header_json)
                .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
            let session_uuid = uuid_opt.unwrap_or_else(|| deterministic_session_uuid(session_id));

            let sess_scope = session_blob_scope(session_id);
            let ctx_scope = context_blob_scope(&header.context_scope);
            let allowed_scopes = [sess_scope.as_str(), ctx_scope.as_str(), UNSCOPED_BLOB_SCOPE];

            let mut candidate_refs = BTreeSet::new();
            collect_scope_blob_refs(&tx, &sess_scope, &mut candidate_refs)?;

            let mut packed_blobs = Vec::new();
            for blob_ref_str in candidate_refs {
                if let Some(stored) = load_blob_in_scopes(&tx, &blob_ref_str, &allowed_scopes)? {
                    let computed = compute_sha256_hex(&stored.bytes);
                    if computed != stored.sha256_hex {
                        return Err(SdkError::Internal(format!(
                            "blob `{blob_ref_str}` digest mismatch while packing session {session_id}"
                        )));
                    }
                    packed_blobs.push((stored.sha256_hex, stored.bytes));
                }
            }
            tx.commit().map_err(sqlite_err)?;
            (header, session_uuid, packed_blobs)
        };

        let mut blob_digests = BTreeMap::new();
        let mut total_uncompressed_bytes = u64::try_from(jsonl_bytes.len()).unwrap_or(u64::MAX);
        for (sha_hex, bytes) in &blobs {
            let byte_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            blob_digests.insert(sha_hex.clone(), byte_len);
            total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(byte_len);
        }

        let manifest = SessionArchiveManifest {
            archive_version: SESSION_ARCHIVE_VERSION,
            session_id,
            session_uuid: session_uuid.clone(),
            context_scope: header.context_scope,
            jsonl_v4_sha256: jsonl_v4_sha256.clone(),
            jsonl_v4_bytes: u64::try_from(jsonl_bytes.len()).unwrap_or(u64::MAX),
            blob_digests,
            total_uncompressed_bytes,
            created_at_unix_ms: now_unix_ms(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|error| {
            SdkError::Internal(format!(
                "failed to serialize SessionArchiveManifest: {error}"
            ))
        })?;
        let manifest_sha256 = compute_sha256_hex(&manifest_bytes);

        let mut gz_encoder = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar_builder = Builder::new(&mut gz_encoder);
            append_tar_member(&mut tar_builder, MANIFEST_MEMBER, &manifest_bytes)?;
            append_tar_member(&mut tar_builder, SESSION_JSONL_MEMBER, jsonl_bytes)?;
            for (sha_hex, bytes) in &blobs {
                let member_path = format!("{BLOBS_PREFIX}{sha_hex}");
                append_tar_member(&mut tar_builder, &member_path, bytes)?;
            }
            tar_builder.finish().map_err(|error| {
                SdkError::Internal(format!("failed to finalize session tar archive: {error}"))
            })?;
        }
        let compressed = gz_encoder.finish().map_err(|error| {
            SdkError::Internal(format!("failed to finalize gzip session archive: {error}"))
        })?;

        let report = SessionPackReport {
            session_id,
            session_uuid,
            compressed_bytes: compressed.len(),
            uncompressed_bytes: total_uncompressed_bytes,
            blob_count: blobs.len(),
            manifest_sha256,
            jsonl_v4_sha256,
        };
        Ok((compressed, report))
    }

    /// Pack `session_id` and atomically write the verified archive to `out_path` with `0600`
    /// permissions (rejecting symlinks).
    pub fn pack_session_to_file(
        &self,
        session_id: SessionId,
        out_path: &Path,
    ) -> Result<SessionPackReport, SdkError> {
        if fs::symlink_metadata(out_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(SdkError::CapabilityDenied(format!(
                "refusing to write session archive to symlink `{}`",
                out_path.display()
            )));
        }
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                private::create_dir_all(parent).map_err(|error| {
                    SdkError::Internal(format!(
                        "failed to create archive parent directory `{}`: {error}",
                        parent.display()
                    ))
                })?;
            }
        }
        let (bytes, report) = self.pack_session_archive(session_id)?;
        private::replace_file(out_path, &bytes).map_err(|error| {
            SdkError::Internal(format!(
                "failed to atomically write session archive `{}`: {error}",
                out_path.display()
            ))
        })?;
        Ok(report)
    }

    /// Verify and unpack a portable single-file session archive into this SQLite store with
    /// strict bounded decompression (`CS-37`) and SHA-256 verification before any write.
    pub fn unpack_session_archive(
        &self,
        archive_bytes: &[u8],
        writer_id: EngineId,
        lease_epoch: LeaseEpoch,
        target_scope_override: Option<ExecutionContextScope>,
    ) -> Result<SessionUnpackReport, SdkError> {
        self.unpack_session_archive_with_limit(
            archive_bytes,
            writer_id,
            lease_epoch,
            target_scope_override,
            MAX_ARCHIVE_UNCOMPRESSED_BYTES,
        )
    }

    /// Unpack a session archive with an explicit uncompressed byte ceiling (capped at
    /// [`MAX_ARCHIVE_UNCOMPRESSED_BYTES`], useful for bounded decompression verification).
    pub fn unpack_session_archive_with_limit(
        &self,
        archive_bytes: &[u8],
        writer_id: EngineId,
        lease_epoch: LeaseEpoch,
        target_scope_override: Option<ExecutionContextScope>,
        max_uncompressed_bytes: u64,
    ) -> Result<SessionUnpackReport, SdkError> {
        if archive_bytes.is_empty() {
            return Err(SdkError::InvalidArgument(
                "session archive is empty".to_owned(),
            ));
        }
        if archive_bytes.len() > MAX_ARCHIVE_COMPRESSED_BYTES {
            return Err(SdkError::InvalidArgument(format!(
                "compressed session archive size {} exceeds limit {MAX_ARCHIVE_COMPRESSED_BYTES}",
                archive_bytes.len()
            )));
        }

        let effective_limit = max_uncompressed_bytes.min(MAX_ARCHIVE_UNCOMPRESSED_BYTES);
        let tar_bytes = decompress_gzip_bounded(archive_bytes, effective_limit)?;
        let extracted = parse_and_verify_tar_archive(&tar_bytes)?;

        let mut header = self.import_jsonl_v4(&extracted.jsonl_v4, writer_id, lease_epoch)?;

        // Restore the packed session UUID and optional relocated target scope cleanly.
        if let Some(new_scope) = target_scope_override {
            let sid_i64 = u64_to_i64(header.session_id.as_u64(), "session_id")?;
            let old_ctx_scope = context_blob_scope(&header.context_scope);
            let new_ctx_scope = context_blob_scope(&new_scope);
            header.context_scope = new_scope;
            let header_json = serde_json::to_string(&header).map_err(|error| {
                SdkError::Internal(format!("failed to serialize updated header: {error}"))
            })?;
            let mut conn = self.lock_conn()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sqlite_err)?;
            tx.execute(
                "UPDATE sessions SET header_json = ?1, session_uuid = ?2 WHERE session_id = ?3",
                params![header_json, extracted.manifest.session_uuid, sid_i64],
            )
            .map_err(sqlite_err)?;
            if old_ctx_scope != new_ctx_scope {
                tx.execute(
                    "UPDATE OR REPLACE blob_scopes SET session_scope = ?1 WHERE session_scope = ?2",
                    params![new_ctx_scope, old_ctx_scope],
                )
                .map_err(sqlite_err)?;
            }
            tx.commit().map_err(sqlite_err)?;
        } else {
            let sid_i64 = u64_to_i64(header.session_id.as_u64(), "session_id")?;
            let mut conn = self.lock_conn()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sqlite_err)?;
            tx.execute(
                "UPDATE sessions SET session_uuid = ?1 WHERE session_id = ?2",
                params![extracted.manifest.session_uuid, sid_i64],
            )
            .map_err(sqlite_err)?;
            tx.commit().map_err(sqlite_err)?;
        }

        Ok(SessionUnpackReport {
            session_id: header.session_id,
            session_uuid: extracted.manifest.session_uuid,
            active_branch_id: header.active_branch_id.as_u64(),
            revision: header.revision,
            verified_blob_count: extracted.manifest.blob_digests.len(),
            jsonl_v4_sha256: extracted.manifest.jsonl_v4_sha256,
            context_scope: header.context_scope,
        })
    }

    /// Read and unpack a portable session archive file from disk (rejecting symlinks and
    /// oversized files before allocating).
    pub fn unpack_session_from_file(
        &self,
        archive_path: &Path,
        writer_id: EngineId,
        lease_epoch: LeaseEpoch,
        target_scope_override: Option<ExecutionContextScope>,
    ) -> Result<SessionUnpackReport, SdkError> {
        let meta = fs::symlink_metadata(archive_path).map_err(|error| {
            SdkError::NotFound(format!(
                "failed to stat session archive `{}`: {error}",
                archive_path.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(SdkError::CapabilityDenied(format!(
                "refusing to unpack symlinked session archive `{}`",
                archive_path.display()
            )));
        }
        if !meta.is_file() {
            return Err(SdkError::InvalidArgument(format!(
                "session archive `{}` is not a regular file",
                archive_path.display()
            )));
        }
        let max_len_u64 = u64::try_from(MAX_ARCHIVE_COMPRESSED_BYTES).unwrap_or(u64::MAX);
        if meta.len() > max_len_u64 {
            return Err(SdkError::InvalidArgument(format!(
                "session archive `{}` size {} exceeds limit {MAX_ARCHIVE_COMPRESSED_BYTES}",
                archive_path.display(),
                meta.len()
            )));
        }
        let bytes = fs::read(archive_path).map_err(|error| {
            SdkError::Internal(format!(
                "failed to read session archive `{}`: {error}",
                archive_path.display()
            ))
        })?;
        self.unpack_session_archive(&bytes, writer_id, lease_epoch, target_scope_override)
    }

    /// Inspect stored lease ownership and 2PC move status for one session without mutating it.
    pub fn inspect_session_lease(
        &self,
        session_id: SessionId,
    ) -> Result<Option<StoredSessionLeaseStatus>, SdkError> {
        struct RawLeaseRow {
            header_json: String,
            session_uuid: Option<String>,
            revision: i64,
            lease_holder: i64,
            lease_epoch: i64,
            lease_valid: i64,
            move_state: String,
        }
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<RawLeaseRow> = conn
            .query_row(
                "SELECT header_json, session_uuid, revision, lease_holder, lease_epoch, lease_valid, move_state
                 FROM sessions WHERE session_id = ?1",
                params![sid_i64],
                |row| {
                    Ok(RawLeaseRow {
                        header_json: row.get(0)?,
                        session_uuid: row.get(1)?,
                        revision: row.get(2)?,
                        lease_holder: row.get(3)?,
                        lease_epoch: row.get(4)?,
                        lease_valid: row.get(5)?,
                        move_state: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(sqlite_err)?;

        let Some(raw) = row else {
            return Ok(None);
        };
        let header: SessionHeader = serde_json::from_str(&raw.header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
        Ok(Some(StoredSessionLeaseStatus {
            session_id,
            session_uuid: raw
                .session_uuid
                .unwrap_or_else(|| deterministic_session_uuid(session_id)),
            lease_holder: EngineId::new(i64_to_u64(raw.lease_holder, "lease_holder")?),
            lease_epoch: LeaseEpoch::new(i64_to_u64(raw.lease_epoch, "lease_epoch")?),
            lease_valid: raw.lease_valid != 0,
            move_state: MoveState::from_db_str(&raw.move_state)?,
            revision: i64_to_u64(raw.revision, "revision")?,
            updated_at_unix_ms: header.updated_at_unix_ms,
        }))
    }

    /// Inspect stored lease statuses for `session_ids` (or all sessions if `session_ids` is empty).
    pub fn inspect_session_leases(
        &self,
        session_ids: &[SessionId],
    ) -> Result<Vec<StoredSessionLeaseStatus>, SdkError> {
        if !session_ids.is_empty() {
            let mut out = Vec::with_capacity(session_ids.len());
            for &session_id in session_ids {
                if let Some(status) = self.inspect_session_lease(session_id)? {
                    out.push(status);
                }
            }
            return Ok(out);
        }

        let ids: Vec<SessionId> = {
            let conn = self.lock_conn()?;
            let mut stmt = conn
                .prepare("SELECT session_id FROM sessions ORDER BY session_id ASC")
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, i64>(0))
                .map_err(sqlite_err)?;
            let mut parsed = Vec::new();
            for row in rows {
                let raw_id = row.map_err(sqlite_err)?;
                parsed.push(SessionId::new(i64_to_u64(raw_id, "session_id")?));
            }
            parsed
        };
        self.inspect_session_leases(&ids)
    }
}

struct ExtractedArchive {
    manifest: SessionArchiveManifest,
    jsonl_v4: String,
}

fn append_tar_member<W: std::io::Write>(
    builder: &mut Builder<W>,
    path: &str,
    bytes: &[u8],
) -> Result<(), SdkError> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    header.set_mode(0o600);
    header.set_mtime(0);
    header.set_cksum();
    builder
        .append_data(&mut header, path, bytes)
        .map_err(|error| SdkError::Internal(format!("failed to write tar entry `{path}`: {error}")))
}

fn decompress_gzip_bounded(compressed: &[u8], max_bytes: u64) -> Result<Vec<u8>, SdkError> {
    let read_cap = max_bytes.saturating_add(1);
    let decoder = GzDecoder::new(Cursor::new(compressed));
    let mut limited = decoder.take(read_cap);
    let mut out = Vec::new();
    limited.read_to_end(&mut out).map_err(|error| {
        SdkError::InvalidArgument(format!("corrupt gzip session archive: {error}"))
    })?;
    let actual_len = u64::try_from(out.len()).unwrap_or(u64::MAX);
    if actual_len > max_bytes {
        return Err(SdkError::InvalidArgument(format!(
            "decompressed session archive exceeds safety limit of {max_bytes} bytes"
        )));
    }
    Ok(out)
}

fn parse_and_verify_tar_archive(tar_bytes: &[u8]) -> Result<ExtractedArchive, SdkError> {
    let mut archive = Archive::new(Cursor::new(tar_bytes));
    let entries = archive.entries().map_err(|error| {
        SdkError::InvalidArgument(format!("corrupt tar archive stream: {error}"))
    })?;

    let mut seen_paths = BTreeSet::new();
    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut jsonl_bytes: Option<Vec<u8>> = None;
    let mut blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut entry_count = 0usize;

    for entry_result in entries {
        entry_count = entry_count.saturating_add(1);
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(SdkError::InvalidArgument(format!(
                "session archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES})"
            )));
        }
        let entry = entry_result.map_err(|error| {
            SdkError::InvalidArgument(format!("corrupt tar member header: {error}"))
        })?;
        let entry_type = entry.header().entry_type();
        if !entry_type.is_file() {
            return Err(SdkError::InvalidArgument(format!(
                "session archive contains disallowed non-regular tar entry type `{entry_type:?}`"
            )));
        }
        let raw_path = entry.path().map_err(|error| {
            SdkError::InvalidArgument(format!("invalid tar member path: {error}"))
        })?;
        let member_path = raw_path
            .to_str()
            .ok_or_else(|| SdkError::InvalidArgument("non-UTF-8 tar member path".to_owned()))?
            .to_owned();
        validate_archive_member_path(&member_path)?;
        if !seen_paths.insert(member_path.clone()) {
            return Err(SdkError::InvalidArgument(format!(
                "duplicate member `{member_path}` in session archive"
            )));
        }

        let declared_size = entry.header().size().map_err(|error| {
            SdkError::InvalidArgument(format!("invalid size header for `{member_path}`: {error}"))
        })?;
        if declared_size > MAX_ARCHIVE_MEMBER_BYTES {
            return Err(SdkError::InvalidArgument(format!(
                "archive member `{member_path}` size {declared_size} exceeds limit {MAX_ARCHIVE_MEMBER_BYTES}"
            )));
        }

        let mut buf = Vec::new();
        let read_cap = MAX_ARCHIVE_MEMBER_BYTES.saturating_add(1);
        entry
            .take(read_cap)
            .read_to_end(&mut buf)
            .map_err(|error| {
                SdkError::InvalidArgument(format!("failed reading member `{member_path}`: {error}"))
            })?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_ARCHIVE_MEMBER_BYTES {
            return Err(SdkError::InvalidArgument(format!(
                "archive member `{member_path}` exceeded size limit {MAX_ARCHIVE_MEMBER_BYTES}"
            )));
        }

        if member_path == MANIFEST_MEMBER {
            manifest_bytes = Some(buf);
        } else if member_path == SESSION_JSONL_MEMBER {
            jsonl_bytes = Some(buf);
        } else if let Some(sha_hex) = member_path.strip_prefix(BLOBS_PREFIX) {
            let validated_digest = ContentDigest::from_hex(sha_hex)?;
            let actual_hex = compute_sha256_hex(&buf);
            if actual_hex != validated_digest.as_hex() {
                return Err(SdkError::InvalidArgument(format!(
                    "blob member `{member_path}` SHA-256 mismatch: computed {actual_hex}"
                )));
            }
            blobs.insert(validated_digest.as_hex().to_owned(), buf);
        } else {
            return Err(SdkError::InvalidArgument(format!(
                "unexpected member `{member_path}` in session archive"
            )));
        }
    }

    let raw_manifest = manifest_bytes.ok_or_else(|| {
        SdkError::InvalidArgument("session archive is missing `manifest.json`".to_owned())
    })?;
    let manifest: SessionArchiveManifest =
        serde_json::from_slice(&raw_manifest).map_err(|error| {
            SdkError::InvalidArgument(format!(
                "invalid `manifest.json` in session archive: {error}"
            ))
        })?;
    if manifest.archive_version != SESSION_ARCHIVE_VERSION {
        return Err(SdkError::InvalidArgument(format!(
            "unsupported session archive version {} (expected {SESSION_ARCHIVE_VERSION})",
            manifest.archive_version
        )));
    }

    let raw_jsonl = jsonl_bytes.ok_or_else(|| {
        SdkError::InvalidArgument("session archive is missing `session.jsonl`".to_owned())
    })?;
    let actual_jsonl_sha = compute_sha256_hex(&raw_jsonl);
    if actual_jsonl_sha != manifest.jsonl_v4_sha256 {
        return Err(SdkError::InvalidArgument(format!(
            "`session.jsonl` SHA-256 mismatch: manifest recorded {}, archive contains {actual_jsonl_sha}",
            manifest.jsonl_v4_sha256
        )));
    }
    if u64::try_from(raw_jsonl.len()).unwrap_or(u64::MAX) != manifest.jsonl_v4_bytes {
        return Err(SdkError::InvalidArgument(
            "`session.jsonl` byte length does not match manifest".to_owned(),
        ));
    }

    if blobs.len() != manifest.blob_digests.len() {
        return Err(SdkError::InvalidArgument(format!(
            "archive blob count ({}) does not match manifest ({})",
            blobs.len(),
            manifest.blob_digests.len()
        )));
    }
    for (expected_hex, &expected_len) in &manifest.blob_digests {
        let Some(blob_bytes) = blobs.get(expected_hex) else {
            return Err(SdkError::InvalidArgument(format!(
                "manifest blob `blobs/{expected_hex}` is missing from archive"
            )));
        };
        if u64::try_from(blob_bytes.len()).unwrap_or(u64::MAX) != expected_len {
            return Err(SdkError::InvalidArgument(format!(
                "blob `blobs/{expected_hex}` byte length does not match manifest"
            )));
        }
    }

    let jsonl_v4 = String::from_utf8(raw_jsonl).map_err(|error| {
        SdkError::InvalidArgument(format!("`session.jsonl` is not valid UTF-8: {error}"))
    })?;
    Ok(ExtractedArchive { manifest, jsonl_v4 })
}

fn validate_archive_member_path(path: &str) -> Result<(), SdkError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains('\0')
        || path
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(SdkError::InvalidArgument(format!(
            "unsafe session archive member path `{path}` rejected"
        )));
    }
    Ok(())
}
