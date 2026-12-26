//! Portable single-file session archive transfer (`pack` / `unpack`) and lease status
//! inspection (`lease`).
//!
//! Archive format (gzip-compressed deterministic tar):
//! - `manifest.json` — SHA-256 manifest covering `session.jsonl` and every `blobs/<sha256>`
//! - `session.jsonl` — lossless OMS v2 JSONL v4 export
//! - `blobs/<sha256>` — every scoped blob referenced by the session
//!
//! Enforces strict bounded decompression (`CS-37`) via `Read::take(limit + 1)` on both the
//! decompressed tar stream AND each member, cross-checks `manifest.json`, `session.jsonl`, and
//! `blobs/<sha256>` byte-for-byte before touching SQLite, and reads archive files through
//! [`ConfinedRoot`] without symlink TOCTOU (`CS-48`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Cursor, Read, Write},
    path::Path,
};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use oms_contracts::{
    ContentDigest, EngineId, ExecutionContextScope, LeaseEpoch, SessionHeader, SessionId,
};
use oms_platform_fs_safe::{ConfinedRoot, FsSafeError};
use oms_platform_user::private;
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tar::{Archive, Builder, EntryType, Header};

use super::SqliteSessionStore;
use crate::{
    jsonl_migration::{ParsedV4Document, UsedSessionId, parse_and_validate_v4_with_external_blobs},
    schema::{
        MoveState, compute_sha256_hex, deterministic_session_uuid, i64_to_u64, now_unix_ms,
        sqlite_err, u64_to_i64, validate_session_uuid,
    },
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
    /// ID of the session in this database.
    pub session_id: SessionId,
    /// ID of the session in the archive. It differs if this database has used that ID already.
    pub archived_session_id: SessionId,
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
    /// `manifest.json`, `session.jsonl` (JSONL v4 with blob metadata referencing `blobs/<sha256>`
    /// without duplicating raw hex bytes), and every authorized `blobs/<sha256>` captured from a
    /// single consistent SQLite read transaction.
    ///
    /// Enforces all unpack safety bounds ([`MAX_ARCHIVE_ENTRIES`], [`MAX_ARCHIVE_MEMBER_BYTES`],
    /// [`MAX_ARCHIVE_UNCOMPRESSED_BYTES`], [`MAX_ARCHIVE_COMPRESSED_BYTES`]) fail-closed during
    /// packing so an archive that could never be unpacked is never emitted (`CS-37`).
    pub fn pack_session_archive(
        &self,
        session_id: SessionId,
    ) -> Result<(Vec<u8>, SessionPackReport), SdkError> {
        self.pack_session_archive_with_limits(
            session_id,
            MAX_ARCHIVE_ENTRIES,
            MAX_ARCHIVE_MEMBER_BYTES,
            MAX_ARCHIVE_UNCOMPRESSED_BYTES,
            MAX_ARCHIVE_COMPRESSED_BYTES,
        )
    }

    /// Pack `session_id` with explicit archive safety bounds (each capped at the corresponding
    /// hard `MAX_ARCHIVE_*` constant) enforced fail-closed before and during tar/gzip emission.
    pub fn pack_session_archive_with_limits(
        &self,
        session_id: SessionId,
        max_entries: usize,
        max_member_bytes: u64,
        max_uncompressed_bytes: u64,
        max_compressed_bytes: usize,
    ) -> Result<(Vec<u8>, SessionPackReport), SdkError> {
        let effective_max_entries = max_entries.min(MAX_ARCHIVE_ENTRIES);
        let effective_max_member_bytes = max_member_bytes.min(MAX_ARCHIVE_MEMBER_BYTES);
        let effective_max_uncompressed_bytes =
            max_uncompressed_bytes.min(MAX_ARCHIVE_UNCOMPRESSED_BYTES);
        let effective_max_compressed_bytes = max_compressed_bytes.min(MAX_ARCHIVE_COMPRESSED_BYTES);

        let snapshot = self.export_jsonl_v4_snapshot(session_id)?;
        let total_entries = 2usize.checked_add(snapshot.blobs.len()).ok_or_else(|| {
            SdkError::InvalidArgument("session archive entry count overflow".to_owned())
        })?;
        if total_entries > effective_max_entries {
            return Err(SdkError::InvalidArgument(format!(
                "session archive entry count {total_entries} exceeds limit {effective_max_entries}"
            )));
        }

        let jsonl_bytes = snapshot.jsonl_v4.as_bytes();
        let jsonl_len = u64::try_from(jsonl_bytes.len()).unwrap_or(u64::MAX);
        if jsonl_len > effective_max_member_bytes {
            return Err(SdkError::InvalidArgument(format!(
                "archive member `{SESSION_JSONL_MEMBER}` size {jsonl_len} exceeds limit {effective_max_member_bytes}"
            )));
        }
        let jsonl_v4_sha256 = compute_sha256_hex(jsonl_bytes);

        let mut blob_digests = BTreeMap::new();
        let mut total_uncompressed_bytes = jsonl_len;
        for (sha_hex, bytes) in &snapshot.blobs {
            let byte_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            if byte_len > effective_max_member_bytes {
                return Err(SdkError::InvalidArgument(format!(
                    "archive member `{BLOBS_PREFIX}{sha_hex}` size {byte_len} exceeds limit {effective_max_member_bytes}"
                )));
            }
            blob_digests.insert(sha_hex.clone(), byte_len);
            total_uncompressed_bytes =
                total_uncompressed_bytes
                    .checked_add(byte_len)
                    .ok_or_else(|| {
                        SdkError::InvalidArgument(
                            "session archive total uncompressed size overflow".to_owned(),
                        )
                    })?;
            if total_uncompressed_bytes > effective_max_uncompressed_bytes {
                return Err(SdkError::InvalidArgument(format!(
                    "uncompressed session archive content size {total_uncompressed_bytes} exceeds limit {effective_max_uncompressed_bytes}"
                )));
            }
        }

        let manifest = SessionArchiveManifest {
            archive_version: SESSION_ARCHIVE_VERSION,
            session_id,
            session_uuid: snapshot.session_uuid.clone(),
            context_scope: snapshot.header.context_scope,
            jsonl_v4_sha256: jsonl_v4_sha256.clone(),
            jsonl_v4_bytes: jsonl_len,
            blob_digests,
            total_uncompressed_bytes,
            created_at_unix_ms: now_unix_ms(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|error| {
            SdkError::Internal(format!(
                "failed to serialize SessionArchiveManifest: {error}"
            ))
        })?;
        let manifest_len = u64::try_from(manifest_bytes.len()).unwrap_or(u64::MAX);
        if manifest_len > effective_max_member_bytes {
            return Err(SdkError::InvalidArgument(format!(
                "archive member `{MANIFEST_MEMBER}` size {manifest_len} exceeds limit {effective_max_member_bytes}"
            )));
        }
        let manifest_sha256 = compute_sha256_hex(&manifest_bytes);

        let compressed_limit_u64 =
            u64::try_from(effective_max_compressed_bytes).unwrap_or(u64::MAX);
        let gz_sink = BoundedCountingWriter::new(
            Vec::new(),
            compressed_limit_u64,
            "compressed session archive",
        );
        let mut gz_encoder = GzEncoder::new(gz_sink, Compression::default());
        {
            let mut tar_sink = BoundedCountingWriter::new(
                &mut gz_encoder,
                effective_max_uncompressed_bytes,
                "uncompressed session archive tar stream",
            );
            let mut tar_builder = Builder::new(&mut tar_sink);
            append_tar_member(&mut tar_builder, MANIFEST_MEMBER, &manifest_bytes)?;
            append_tar_member(&mut tar_builder, SESSION_JSONL_MEMBER, jsonl_bytes)?;
            for (sha_hex, bytes) in &snapshot.blobs {
                let member_path = format!("{BLOBS_PREFIX}{sha_hex}");
                append_tar_member(&mut tar_builder, &member_path, bytes)?;
            }
            tar_builder
                .finish()
                .map_err(|error| map_pack_io_err("finalize session tar archive", &error))?;
            drop(tar_builder);
            tar_sink
                .flush()
                .map_err(|error| map_pack_io_err("flush session tar archive", &error))?;
        }
        let compressed = gz_encoder
            .finish()
            .map_err(|error| map_pack_io_err("finalize gzip session archive", &error))?
            .into_inner();
        if compressed.len() > effective_max_compressed_bytes {
            return Err(SdkError::InvalidArgument(format!(
                "compressed session archive size {} exceeds limit {effective_max_compressed_bytes}",
                compressed.len()
            )));
        }

        let report = SessionPackReport {
            session_id,
            session_uuid: snapshot.session_uuid,
            compressed_bytes: compressed.len(),
            uncompressed_bytes: total_uncompressed_bytes,
            blob_count: snapshot.blobs.len(),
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
    /// strict bounded decompression (`CS-37`), full manifest-vs-JSONL-vs-blob cross-verification,
    /// and a single atomic `BEGIN IMMEDIATE` transaction (never modifying other tenants' blobs).
    ///
    /// If this database has used the session ID already, the session gets the next free one, and
    /// everything that was made from the old ID changes with it. Fails if this database still has
    /// the same session.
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
        let validated_uuid = validate_session_uuid(&extracted.manifest.session_uuid)?;

        let parsed =
            parse_and_validate_v4_with_external_blobs(&extracted.jsonl_v4, Some(&extracted.blobs))?;
        verify_manifest_matches_parsed_v4(&extracted.manifest, &parsed, &extracted.blobs)?;

        let imported = self.import_parsed_v4(
            parsed,
            writer_id,
            lease_epoch,
            Some(&validated_uuid),
            target_scope_override,
            UsedSessionId::Replace,
        )?;
        let header = imported.header;

        Ok(SessionUnpackReport {
            session_id: header.session_id,
            archived_session_id: extracted.manifest.session_id,
            session_uuid: imported.session_uuid,
            active_branch_id: header.active_branch_id.as_u64(),
            revision: header.revision,
            verified_blob_count: extracted.manifest.blob_digests.len(),
            jsonl_v4_sha256: extracted.manifest.jsonl_v4_sha256,
            context_scope: header.context_scope,
        })
    }

    /// Read and unpack a portable session archive file from disk via [`ConfinedRoot`] bounded
    /// regular-file reading (zero symlink TOCTOU, bounded read `CS-37`/`CS-48`).
    pub fn unpack_session_from_file(
        &self,
        archive_path: &Path,
        writer_id: EngineId,
        lease_epoch: LeaseEpoch,
        target_scope_override: Option<ExecutionContextScope>,
    ) -> Result<SessionUnpackReport, SdkError> {
        let bytes = read_archive_file_confined(archive_path)?;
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
        let target_ids: Vec<SessionId> = if session_ids.is_empty() {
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
        } else {
            session_ids.to_vec()
        };

        let mut out = Vec::with_capacity(target_ids.len());
        for session_id in target_ids {
            if let Some(status) = self.inspect_session_lease(session_id)? {
                out.push(status);
            }
        }
        Ok(out)
    }
}

struct ExtractedArchive {
    manifest: SessionArchiveManifest,
    jsonl_v4: String,
    blobs: BTreeMap<String, Vec<u8>>,
}

fn read_archive_file_confined(archive_path: &Path) -> Result<Vec<u8>, SdkError> {
    let file_name = archive_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            SdkError::InvalidArgument(format!(
                "invalid session archive file path `{}`",
                archive_path.display()
            ))
        })?;
    let parent = match archive_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let root = ConfinedRoot::open(parent).map_err(|error| map_fs_safe_err(archive_path, error))?;
    let bounded = root
        .read_file_bounded(file_name, MAX_ARCHIVE_COMPRESSED_BYTES)
        .map_err(|error| map_fs_safe_err(archive_path, error))?;
    if bounded.truncated {
        return Err(SdkError::InvalidArgument(format!(
            "session archive `{}` exceeds compressed size limit {MAX_ARCHIVE_COMPRESSED_BYTES}",
            archive_path.display()
        )));
    }
    Ok(bounded.bytes)
}

fn map_fs_safe_err(archive_path: &Path, error: FsSafeError) -> SdkError {
    match error {
        FsSafeError::SymlinkBlocked { .. } => SdkError::CapabilityDenied(format!(
            "refusing to unpack symlinked session archive `{}`",
            archive_path.display()
        )),
        FsSafeError::NotFound { .. } => SdkError::NotFound(format!(
            "session archive `{}` not found",
            archive_path.display()
        )),
        FsSafeError::NotARegularFile { .. } | FsSafeError::InvalidPath { .. } => {
            SdkError::InvalidArgument(format!(
                "session archive `{}` is not a valid regular file: {error}",
                archive_path.display()
            ))
        }
        other => SdkError::Internal(format!(
            "failed to read session archive `{}`: {other}",
            archive_path.display()
        )),
    }
}

fn verify_manifest_matches_parsed_v4(
    manifest: &SessionArchiveManifest,
    parsed: &ParsedV4Document,
    tar_blobs: &BTreeMap<String, Vec<u8>>,
) -> Result<(), SdkError> {
    if parsed.envelope.header.session_id != manifest.session_id {
        return Err(SdkError::InvalidArgument(format!(
            "manifest session_id ({}) does not match session.jsonl ({})",
            manifest.session_id, parsed.envelope.header.session_id
        )));
    }
    if parsed.envelope.header.context_scope != manifest.context_scope {
        return Err(SdkError::InvalidArgument(
            "manifest context_scope does not match session.jsonl".to_owned(),
        ));
    }

    let mut expected_total = manifest.jsonl_v4_bytes;
    for &byte_len in manifest.blob_digests.values() {
        expected_total = expected_total.checked_add(byte_len).ok_or_else(|| {
            SdkError::InvalidArgument("manifest total_uncompressed_bytes overflow".to_owned())
        })?;
    }
    if manifest.total_uncompressed_bytes != expected_total {
        return Err(SdkError::InvalidArgument(format!(
            "manifest total_uncompressed_bytes ({}) does not match sum of members ({expected_total})",
            manifest.total_uncompressed_bytes
        )));
    }

    let mut jsonl_blobs: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for blob in &parsed.blobs {
        if jsonl_blobs
            .insert(blob.sha256_hex.as_str(), blob.bytes.as_slice())
            .is_some()
        {
            return Err(SdkError::InvalidArgument(format!(
                "duplicate inline blob `{}` in session.jsonl",
                blob.sha256_hex
            )));
        }
    }

    if jsonl_blobs.len() != tar_blobs.len() || jsonl_blobs.len() != manifest.blob_digests.len() {
        return Err(SdkError::InvalidArgument(format!(
            "session.jsonl blob count ({}) does not match verified tar blobs ({}) / manifest ({})",
            jsonl_blobs.len(),
            tar_blobs.len(),
            manifest.blob_digests.len()
        )));
    }

    for (sha_hex, tar_bytes) in tar_blobs {
        let Some(&jsonl_bytes) = jsonl_blobs.get(sha_hex.as_str()) else {
            return Err(SdkError::InvalidArgument(format!(
                "verified tar blob `blobs/{sha_hex}` is absent from session.jsonl"
            )));
        };
        if jsonl_bytes != tar_bytes.as_slice() {
            return Err(SdkError::InvalidArgument(format!(
                "inline session.jsonl bytes for blob `{sha_hex}` do not match `blobs/{sha_hex}`"
            )));
        }
    }
    Ok(())
}

struct BoundedCountingWriter<W> {
    inner: W,
    written: u64,
    limit: u64,
    label: &'static str,
}

impl<W> BoundedCountingWriter<W> {
    const fn new(inner: W, limit: u64, label: &'static str) -> Self {
        Self {
            inner,
            written: 0,
            limit,
            label,
        }
    }

    fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for BoundedCountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if self.written.saturating_add(len) > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} exceeds safety limit of {} bytes",
                    self.label, self.limit
                ),
            ));
        }
        let wrote = self.inner.write(buf)?;
        self.written = self
            .written
            .saturating_add(u64::try_from(wrote).unwrap_or(u64::MAX));
        Ok(wrote)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn map_pack_io_err(context: &str, error: &io::Error) -> SdkError {
    if error.kind() == io::ErrorKind::InvalidData {
        SdkError::InvalidArgument(error.to_string())
    } else {
        SdkError::Internal(format!("failed to {context}: {error}"))
    }
}

fn append_tar_member<W: Write>(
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
        .map_err(|error| map_pack_io_err(&format!("write tar entry `{path}`"), &error))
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
    Ok(ExtractedArchive {
        manifest,
        jsonl_v4,
        blobs,
    })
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
