//! Confined archive file I/O and strict `.tar` / `.tar.gz` encoding & verification
//! (`CS-37`, `CS-48`, `CS-49`).

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Cursor, Read, Write},
    path::{Component, Path, PathBuf},
};

use flate2::{Compression, read::MultiGzDecoder, write::GzEncoder};
use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError, validate_relative_path};
use oms_platform_user::{canonicalize, private};
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};
use tar::{Archive, Builder, EntryType, Header};

use super::{
    BLOBS_PREFIX, MANIFEST_MEMBER, MAX_ARCHIVE_COMPRESSED_BYTES, MAX_ARCHIVE_ENTRIES,
    MAX_ARCHIVE_MEMBER_BYTES, SESSION_ARCHIVE_VERSION, SESSION_JSONL_MEMBER,
    SessionArchiveManifest,
};
use crate::schema::compute_sha256_hex;

/// Wire/file encoding format for portable single-file session archives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionArchiveFormat {
    /// Deterministic plain POSIX/GNU `.tar` archive.
    Tar,
    /// Deterministic gzip-compressed `.tar.gz` archive (default).
    #[default]
    TarGz,
}

impl SessionArchiveFormat {
    /// Select archive format from the output filename (`.tar` selects plain tar; `.tar.gz`,
    /// `.tgz`, and all other extensions select gzip-compressed tar).
    pub fn from_path(path: &Path) -> Self {
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("tar"))
        {
            Self::Tar
        } else {
            Self::TarGz
        }
    }
}

pub(super) struct ExtractedArchive {
    pub(super) manifest: SessionArchiveManifest,
    pub(super) jsonl_v4: String,
    pub(super) blobs: BTreeMap<String, Vec<u8>>,
}

/// Encode `manifest_bytes`, `jsonl_bytes`, and `blobs` into a deterministic `.tar` or `.tar.gz`
/// archive while enforcing strict size bounds (`CS-37`).
pub(super) fn encode_session_archive(
    format: SessionArchiveFormat,
    manifest_bytes: &[u8],
    jsonl_bytes: &[u8],
    blobs: &[(String, Vec<u8>)],
    max_uncompressed_bytes: u64,
    max_output_bytes: usize,
) -> Result<Vec<u8>, SdkError> {
    let output_limit_u64 = u64::try_from(max_output_bytes).unwrap_or(u64::MAX);
    let encoded = match format {
        SessionArchiveFormat::Tar => {
            let effective_tar_limit = max_uncompressed_bytes.min(output_limit_u64);
            let mut tar_sink = BoundedCountingWriter::new(
                Vec::new(),
                effective_tar_limit,
                "uncompressed session tar archive",
            );
            write_tar_members(&mut tar_sink, manifest_bytes, jsonl_bytes, blobs)?;
            tar_sink.into_inner()
        }
        SessionArchiveFormat::TarGz => {
            let gz_sink = BoundedCountingWriter::new(
                Vec::new(),
                output_limit_u64,
                "compressed session archive",
            );
            let mut gz_encoder = GzEncoder::new(gz_sink, Compression::default());
            {
                let mut tar_sink = BoundedCountingWriter::new(
                    &mut gz_encoder,
                    max_uncompressed_bytes,
                    "uncompressed session archive tar stream",
                );
                write_tar_members(&mut tar_sink, manifest_bytes, jsonl_bytes, blobs)?;
                tar_sink
                    .flush()
                    .map_err(|error| map_pack_io_err("flush session tar archive", &error))?;
            }
            gz_encoder
                .finish()
                .map_err(|error| map_pack_io_err("finalize gzip session archive", &error))?
                .into_inner()
        }
    };
    if encoded.len() > max_output_bytes {
        return Err(SdkError::InvalidArgument(format!(
            "session archive size {} exceeds limit {max_output_bytes}",
            encoded.len()
        )));
    }
    Ok(encoded)
}

fn write_tar_members<W: Write>(
    sink: &mut W,
    manifest_bytes: &[u8],
    jsonl_bytes: &[u8],
    blobs: &[(String, Vec<u8>)],
) -> Result<(), SdkError> {
    let mut tar_builder = Builder::new(sink);
    append_tar_member(&mut tar_builder, MANIFEST_MEMBER, manifest_bytes)?;
    append_tar_member(&mut tar_builder, SESSION_JSONL_MEMBER, jsonl_bytes)?;
    for (sha_hex, bytes) in blobs {
        let member_path = format!("{BLOBS_PREFIX}{sha_hex}");
        append_tar_member(&mut tar_builder, &member_path, bytes)?;
    }
    tar_builder
        .finish()
        .map_err(|error| map_pack_io_err("finalize session tar archive", &error))
}

/// Read an archive file from disk strictly through [`ConfinedRoot`] without following symlinks
/// (including intermediate ancestor symlinks) and enforcing [`MAX_ARCHIVE_COMPRESSED_BYTES`]
/// (`CS-37`/`CS-48`).
pub(super) fn read_archive_file_confined(archive_path: &Path) -> Result<Vec<u8>, SdkError> {
    let (parent, file_name) = split_confined_archive_path(archive_path)?;
    reject_archive_ancestor_symlinks(parent, archive_path)?;
    let canonical_parent = canonicalize(parent).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            SdkError::NotFound(format!(
                "session archive `{}` not found",
                archive_path.display()
            ))
        } else {
            SdkError::Internal(format!(
                "failed to resolve archive parent directory `{}`: {error}",
                parent.display()
            ))
        }
    })?;
    let root = ConfinedRoot::open(&canonical_parent)
        .map_err(|error| map_fs_safe_err(archive_path, error))?;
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

/// Validate `out_path` via ancestor symlink inspection and [`ConfinedRoot`] (rejecting parent
/// traversal, intermediate or direct symlinked parents, dangling parent symlinks, symlinked
/// leaves, directories, and special files) and atomically write `bytes` with `0600` permissions
/// (`CS-48`/`CS-49`).
pub(super) fn write_archive_file_confined(out_path: &Path, bytes: &[u8]) -> Result<(), SdkError> {
    let (parent, file_name) = split_confined_archive_path(out_path)?;
    reject_archive_ancestor_symlinks(parent, out_path)?;
    match std::fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() && !is_macos_os_root_symlink(parent) => {
            return Err(SdkError::CapabilityDenied(format!(
                "refusing to write session archive inside symlinked directory `{}`",
                parent.display()
            )));
        }
        Ok(meta) if !meta.file_type().is_dir() && !is_macos_os_root_symlink(parent) => {
            return Err(SdkError::InvalidArgument(format!(
                "session archive parent `{}` is not a directory",
                parent.display()
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            private::create_dir_all(parent).map_err(|err| {
                SdkError::Internal(format!(
                    "failed to create archive parent directory `{}`: {err}",
                    parent.display()
                ))
            })?;
        }
        Err(error) => {
            return Err(SdkError::Internal(format!(
                "failed to stat archive parent directory `{}`: {error}",
                parent.display()
            )));
        }
    }
    let canonical_parent = canonicalize(parent).map_err(|error| {
        SdkError::Internal(format!(
            "failed to resolve archive parent directory `{}`: {error}",
            parent.display()
        ))
    })?;
    let root =
        ConfinedRoot::open(&canonical_parent).map_err(|error| map_fs_safe_err(out_path, error))?;
    match root.stat_entry(file_name) {
        Ok(entry) if entry.kind == EntryKind::File => {}
        Ok(entry) if entry.kind == EntryKind::Symlink => {
            return Err(SdkError::CapabilityDenied(format!(
                "refusing to write session archive to symlink `{}`",
                out_path.display()
            )));
        }
        Ok(entry) => {
            return Err(SdkError::InvalidArgument(format!(
                "refusing to write session archive to non-regular entry ({:?}) `{}`",
                entry.kind,
                out_path.display()
            )));
        }
        Err(FsSafeError::NotFound { .. }) => {}
        Err(error) => return Err(map_fs_safe_err(out_path, error)),
    }
    let canonical_out = canonical_parent.join(file_name);
    private::replace_file(&canonical_out, bytes).map_err(|error| {
        SdkError::Internal(format!(
            "failed to atomically write session archive `{}`: {error}",
            out_path.display()
        ))
    })
}

fn is_macos_os_root_symlink(path: &Path) -> bool {
    cfg!(target_os = "macos") && matches!(path.to_str(), Some("/tmp" | "/var" | "/etc"))
}

fn reject_archive_ancestor_symlinks(dir: &Path, display_path: &Path) -> Result<(), SdkError> {
    let mut prefix = PathBuf::new();
    for component in dir.components() {
        prefix.push(component);
        if matches!(component, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        if is_macos_os_root_symlink(&prefix) {
            continue;
        }
        match std::fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SdkError::CapabilityDenied(format!(
                        "refusing session archive path `{}` traversing symlinked ancestor `{}`",
                        display_path.display(),
                        prefix.display()
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(SdkError::InvalidArgument(format!(
                        "session archive path `{}` has non-directory ancestor `{}`",
                        display_path.display(),
                        prefix.display()
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(SdkError::Internal(format!(
                    "failed to stat archive ancestor directory `{}`: {error}",
                    prefix.display()
                )));
            }
        }
    }
    Ok(())
}

fn split_confined_archive_path(path: &Path) -> Result<(&Path, &str), SdkError> {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(SdkError::InvalidArgument(format!(
            "session archive path `{}` must not contain `..` traversal segments",
            path.display()
        )));
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            SdkError::InvalidArgument(format!(
                "invalid session archive file path `{}`",
                path.display()
            ))
        })?;
    validate_relative_path(file_name).map_err(|error| map_fs_safe_err(path, error))?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    Ok((parent, file_name))
}

fn map_fs_safe_err(archive_path: &Path, error: FsSafeError) -> SdkError {
    match error {
        FsSafeError::SymlinkBlocked { .. } => SdkError::CapabilityDenied(format!(
            "refusing symlinked session archive path `{}`",
            archive_path.display()
        )),
        FsSafeError::NotFound { .. } => SdkError::NotFound(format!(
            "session archive `{}` not found",
            archive_path.display()
        )),
        FsSafeError::NotARegularFile { .. }
        | FsSafeError::InvalidPath { .. }
        | FsSafeError::ReservedMetadataPath { .. } => SdkError::InvalidArgument(format!(
            "session archive `{}` is not a valid regular file: {error}",
            archive_path.display()
        )),
        other => SdkError::Internal(format!(
            "failed to access session archive `{}`: {other}",
            archive_path.display()
        )),
    }
}

/// Detect `.tar.gz` vs plain `.tar` and obtain bounded tar stream bytes (`CS-37`).
pub(super) fn decode_archive_to_tar_bounded(
    archive_bytes: &[u8],
    max_uncompressed_bytes: u64,
) -> Result<Vec<u8>, SdkError> {
    let is_gzip = archive_bytes.first() == Some(&0x1f) && archive_bytes.get(1) == Some(&0x8b);
    if is_gzip {
        decompress_gzip_bounded(archive_bytes, max_uncompressed_bytes)
    } else {
        let len_u64 = u64::try_from(archive_bytes.len()).unwrap_or(u64::MAX);
        if len_u64 > max_uncompressed_bytes {
            return Err(SdkError::InvalidArgument(format!(
                "plain tar session archive size {len_u64} exceeds safety limit of {max_uncompressed_bytes} bytes"
            )));
        }
        Ok(archive_bytes.to_vec())
    }
}

fn decompress_gzip_bounded(compressed: &[u8], max_bytes: u64) -> Result<Vec<u8>, SdkError> {
    let read_cap = max_bytes.saturating_add(1);
    let decoder = MultiGzDecoder::new(Cursor::new(compressed));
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

/// Strictly parse and validate every tar member (`CS-37`, `CS-48`, `CS-49`):
/// - Rejects symlinks, hardlinks, char/block devices, FIFOs, directories, GNU sparse, GNU long
///   links, and regular entries carrying non-empty `link_name` or PAX `linkpath`/`GNU.sparse.*`.
/// - Rejects traversal (`..`, `.`), absolute paths (`/`, `\`), backslashes, control chars, and
///   duplicate or unexpected members.
/// - Verifies `manifest.json`, `session.jsonl`, and every `blobs/<sha256>` SHA-256 and byte length.
pub(super) fn parse_and_verify_tar_archive(tar_bytes: &[u8]) -> Result<ExtractedArchive, SdkError> {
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
        let mut entry = entry_result.map_err(|error| {
            SdkError::InvalidArgument(format!("corrupt tar member header: {error}"))
        })?;
        let entry_type = entry.header().entry_type();
        if !entry_type.is_file() {
            return Err(SdkError::InvalidArgument(format!(
                "session archive contains disallowed non-regular tar entry type `{entry_type:?}`"
            )));
        }
        let has_link_target = match entry.link_name() {
            Ok(Some(link)) => !link.as_os_str().is_empty(),
            Ok(None) => false,
            Err(error) => {
                return Err(SdkError::InvalidArgument(format!(
                    "invalid link header in tar entry: {error}"
                )));
            }
        };
        if has_link_target {
            return Err(SdkError::InvalidArgument(
                "session archive contains disallowed link target on regular tar entry".to_owned(),
            ));
        }
        reject_unsafe_pax_extensions(&mut entry)?;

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

fn reject_unsafe_pax_extensions<R: Read>(entry: &mut tar::Entry<'_, R>) -> Result<(), SdkError> {
    let Some(extensions) = entry
        .pax_extensions()
        .map_err(|error| SdkError::InvalidArgument(format!("corrupt PAX extensions: {error}")))?
    else {
        return Ok(());
    };
    for ext in extensions {
        let ext =
            ext.map_err(|error| SdkError::InvalidArgument(format!("corrupt PAX record: {error}")))?;
        let key = ext.key().map_err(|error| {
            SdkError::InvalidArgument(format!("non-UTF-8 PAX extension key: {error}"))
        })?;
        if key == "linkpath" || key.starts_with("GNU.sparse.") {
            return Err(SdkError::InvalidArgument(format!(
                "session archive contains disallowed PAX extension `{key}`"
            )));
        }
    }
    Ok(())
}

fn validate_archive_member_path(path: &str) -> Result<(), SdkError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains('\0')
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(SdkError::InvalidArgument(format!(
            "unsafe session archive member path `{path}` rejected"
        )));
    }
    validate_relative_path(path).map_err(|error| {
        SdkError::InvalidArgument(format!(
            "unsafe session archive member path `{path}` rejected: {error}"
        ))
    })?;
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
