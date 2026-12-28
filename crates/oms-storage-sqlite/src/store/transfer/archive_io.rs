//! Confined archive file I/O and strict `.tar` / `.tar.gz` encoding & verification
//! (`CS-37`, `CS-48`, `CS-49`).

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    io::{self, Cursor, Read, Write},
    path::{Component, Path, PathBuf},
};

use flate2::{Compression, read::MultiGzDecoder, write::GzEncoder};
use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{
    ConfinedRoot, FsSafeError, MAX_PATH_BYTES, MAX_PATH_DEPTH, is_reserved_metadata_component,
    validate_relative_path,
};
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
    run_confined_archive_op(archive_path, false, |root, rel_path| {
        read_archive_under_confined_root(root, rel_path, archive_path)
    })
}

/// Validate `out_path` and atomically write `bytes` strictly handle-relative through
/// [`ConfinedRoot`] (rejecting parent traversal, intermediate or direct symlinked parents,
/// dangling parent symlinks, symlinked leaves, directories, and special files) without resolving
/// or creating missing ancestors through ambient paths, preserving `0600` file permissions on Unix
/// (`CS-48`/`CS-49`).
pub(super) fn write_archive_file_confined(out_path: &Path, bytes: &[u8]) -> Result<(), SdkError> {
    write_archive_file_confined_with_hook(out_path, bytes, || {})
}

fn write_archive_file_confined_with_hook(
    out_path: &Path,
    bytes: &[u8],
    after_open: impl FnOnce(),
) -> Result<(), SdkError> {
    let mut after_open = Some(after_open);
    run_confined_archive_op(out_path, true, |root, rel_path| {
        if let Some(hook) = after_open.take() {
            hook();
        }
        write_archive_under_confined_root(root, rel_path, bytes, out_path)
    })
}

enum ConfinedOpError {
    FsSafe(FsSafeError),
    Sdk(SdkError),
}

impl ConfinedOpError {
    fn into_sdk(self, display_path: &Path) -> SdkError {
        match self {
            Self::FsSafe(error) => map_fs_safe_err(display_path, error),
            Self::Sdk(error) => error,
        }
    }
}

fn read_archive_under_confined_root(
    root: &ConfinedRoot,
    rel_path: &str,
    display_path: &Path,
) -> Result<Vec<u8>, ConfinedOpError> {
    let bounded = root
        .read_file_bounded(rel_path, MAX_ARCHIVE_COMPRESSED_BYTES)
        .map_err(ConfinedOpError::FsSafe)?;
    if bounded.truncated {
        return Err(ConfinedOpError::Sdk(SdkError::InvalidArgument(format!(
            "session archive `{}` exceeds compressed size limit {MAX_ARCHIVE_COMPRESSED_BYTES}",
            display_path.display()
        ))));
    }
    Ok(bounded.bytes)
}

#[cfg(unix)]
fn write_archive_under_confined_root(
    root: &ConfinedRoot,
    rel_path: &str,
    bytes: &[u8],
    display_path: &Path,
) -> Result<(), ConfinedOpError> {
    use std::os::unix::fs::PermissionsExt;

    use oms_platform_fs_safe::EntryKind;

    const PRIVATE_FILE_MODE: u32 = 0o600;

    let created_placeholder = match root.stat_entry(rel_path) {
        Ok(entry) if entry.kind == EntryKind::File => false,
        Ok(entry) if entry.kind == EntryKind::Symlink => {
            return Err(ConfinedOpError::Sdk(SdkError::CapabilityDenied(format!(
                "refusing to write session archive to symlink `{}`",
                display_path.display()
            ))));
        }
        Ok(entry) => {
            return Err(ConfinedOpError::Sdk(SdkError::InvalidArgument(format!(
                "refusing to write session archive to non-regular entry ({:?}) `{}`",
                entry.kind,
                display_path.display()
            ))));
        }
        Err(FsSafeError::NotFound { .. }) => {
            // Stage an empty placeholder strictly handle-relative (creating any missing parent
            // directories beneath `root` without ambient paths) and tighten it to `0o600` via its
            // open handle BEFORE writing any archive payload so session bytes are never exposed at
            // `0o644` even transiently.
            match root.write_file_atomic(rel_path, &[], true, false) {
                Ok(()) => true,
                Err(FsSafeError::AlreadyExists { .. }) => false,
                Err(error) => return Err(ConfinedOpError::FsSafe(error)),
            }
        }
        Err(error) => return Err(ConfinedOpError::FsSafe(error)),
    };

    let tighten_and_write = || -> Result<(), ConfinedOpError> {
        let file = root
            .open_file_readonly(rel_path)
            .map_err(ConfinedOpError::FsSafe)?;
        let current_mode = file
            .metadata()
            .map_err(|error| {
                ConfinedOpError::Sdk(SdkError::Internal(format!(
                    "failed to stat session archive `{}`: {error}",
                    display_path.display()
                )))
            })?
            .permissions()
            .mode()
            & 0o777;
        if current_mode != PRIVATE_FILE_MODE {
            file.set_permissions(std::fs::Permissions::from_mode(PRIVATE_FILE_MODE))
                .map_err(|error| {
                    ConfinedOpError::Sdk(SdkError::Internal(format!(
                        "failed to set 0o600 on session archive `{}`: {error}",
                        display_path.display()
                    )))
                })?;
        }
        drop(file);

        // `rel_path` now exists as a `0o600` regular file, so `ConfinedRoot::write_file_atomic`
        // preserves `0o600` on the exclusive sibling temporary file before writing `bytes`,
        // syncs it, and atomically renames it into place strictly relative to the confined handle.
        root.write_file_atomic(rel_path, bytes, false, true)
            .map_err(ConfinedOpError::FsSafe)
    };

    let outcome = tighten_and_write();
    if outcome.is_err() && created_placeholder {
        let _ = root.remove_file(rel_path).ok();
    }
    outcome
}

#[cfg(not(unix))]
fn write_archive_under_confined_root(
    root: &ConfinedRoot,
    rel_path: &str,
    bytes: &[u8],
    _display_path: &Path,
) -> Result<(), ConfinedOpError> {
    root.write_file_atomic(rel_path, bytes, true, true)
        .map_err(ConfinedOpError::FsSafe)
}

struct ParsedArchivePath<'a> {
    anchor_base: PathBuf,
    segments: Vec<&'a OsStr>,
}

fn parse_confined_archive_path<'a>(
    normalized_path: &'a Path,
    display_path: &Path,
) -> Result<ParsedArchivePath<'a>, SdkError> {
    if display_path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(SdkError::InvalidArgument(format!(
            "session archive path `{}` must not contain `..` traversal segments",
            display_path.display()
        )));
    }

    let mut anchor_base = PathBuf::new();
    let mut has_prefix = false;
    let mut has_root = false;
    let mut segments = Vec::new();
    for component in normalized_path.components() {
        match component {
            Component::Prefix(prefix) => {
                has_prefix = true;
                anchor_base.push(prefix.as_os_str());
            }
            Component::RootDir => {
                has_root = true;
                anchor_base.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(SdkError::InvalidArgument(format!(
                    "session archive path `{}` must not contain `..` traversal segments",
                    display_path.display()
                )));
            }
            Component::Normal(segment) => segments.push(segment),
        }
    }

    if has_prefix && !has_root {
        return Err(SdkError::InvalidArgument(format!(
            "session archive path `{}` must not use a drive-relative prefix",
            display_path.display()
        )));
    }
    if !has_prefix && !has_root {
        anchor_base.push(".");
    }

    let Some(leaf_os) = segments.last().copied() else {
        return Err(SdkError::InvalidArgument(format!(
            "invalid session archive file path `{}`",
            display_path.display()
        )));
    };
    let leaf = leaf_os.to_str().ok_or_else(|| {
        SdkError::InvalidArgument(format!(
            "invalid session archive file path `{}`",
            display_path.display()
        ))
    })?;
    validate_relative_path(leaf).map_err(|error| map_fs_safe_err(display_path, error))?;

    Ok(ParsedArchivePath {
        anchor_base,
        segments,
    })
}

fn run_confined_archive_op<T>(
    display_path: &Path,
    for_write: bool,
    mut op: impl FnMut(&ConfinedRoot, &str) -> Result<T, ConfinedOpError>,
) -> Result<T, SdkError> {
    let normalized = normalize_macos_os_root_symlink_path(display_path);
    let parsed = parse_confined_archive_path(normalized.as_ref(), display_path)?;
    let parent_count = parsed.segments.len().saturating_sub(1);
    let min_anchor_len = minimum_anchor_len(&parsed.segments, parent_count, for_write);

    let (initial_anchor, initial_anchor_len) = build_verified_existing_anchor(
        &parsed.anchor_base,
        &parsed.segments,
        min_anchor_len,
        display_path,
    )?;
    let initial_rel = join_confined_rel_path(
        parsed.segments.get(initial_anchor_len..).unwrap_or(&[]),
        display_path,
    )?;

    let (first_attempt, root_open_denied) = match ConfinedRoot::open(&initial_anchor) {
        Ok(root) => (op(&root, &initial_rel), false),
        Err(FsSafeError::PermissionDenied { path }) => (
            Err(ConfinedOpError::FsSafe(FsSafeError::PermissionDenied {
                path,
            })),
            true,
        ),
        Err(error) => (Err(ConfinedOpError::FsSafe(error)), false),
    };

    match first_attempt {
        Ok(value) => Ok(value),
        Err(ConfinedOpError::FsSafe(FsSafeError::PermissionDenied { .. }))
            if initial_anchor_len < parent_count =>
        {
            // A traverse-only (`--x`) ancestor directory can deny `O_RDONLY` /
            // `FILE_LIST_DIRECTORY` when walking from the filesystem root. Advance only past
            // existing, verified non-symlink parent directories that themselves deny directory
            // listing (never creating missing directories through ambient paths) and keep every
            // remaining ancestor traversal, missing-parent creation, and file I/O strictly
            // handle-relative under the highest openable `ConfinedRoot`.
            let Some((deeper_root, deeper_anchor_len)) =
                open_highest_readable_ancestor_after_denied(
                    &initial_anchor,
                    &parsed.segments,
                    initial_anchor_len,
                    parent_count,
                    root_open_denied,
                    display_path,
                )?
            else {
                return Err(map_fs_safe_err(
                    display_path,
                    FsSafeError::PermissionDenied {
                        path: display_path.display().to_string(),
                    },
                ));
            };
            let deeper_rel = join_confined_rel_path(
                parsed.segments.get(deeper_anchor_len..).unwrap_or(&[]),
                display_path,
            )?;
            op(&deeper_root, &deeper_rel).map_err(|error| error.into_sdk(display_path))
        }
        Err(error) => Err(error.into_sdk(display_path)),
    }
}

fn open_highest_readable_ancestor_after_denied(
    initial_anchor: &Path,
    segments: &[&OsStr],
    initial_anchor_len: usize,
    parent_count: usize,
    initial_anchor_denied: bool,
    display_path: &Path,
) -> Result<Option<(ConfinedRoot, usize)>, SdkError> {
    let mut prefix = initial_anchor.to_path_buf();
    let mut saw_denied_ancestor = initial_anchor_denied;
    let mut candidate_root: Option<(ConfinedRoot, usize)> = None;

    for (offset, segment) in segments
        .get(initial_anchor_len..parent_count)
        .unwrap_or(&[])
        .iter()
        .enumerate()
    {
        let next_len = initial_anchor_len.saturating_add(offset).saturating_add(1);
        let candidate = prefix.join(segment);
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SdkError::CapabilityDenied(format!(
                        "refusing session archive path `{}` traversing symlinked ancestor `{}`",
                        display_path.display(),
                        candidate.display()
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(SdkError::InvalidArgument(format!(
                        "session archive path `{}` has non-directory ancestor `{}`",
                        display_path.display(),
                        candidate.display()
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(SdkError::Internal(format!(
                    "failed to stat archive ancestor directory `{}`: {error}",
                    candidate.display()
                )));
            }
        }
        prefix = candidate;

        match ConfinedRoot::open(&prefix) {
            Ok(root) => {
                if saw_denied_ancestor && candidate_root.is_none() {
                    candidate_root = Some((root, next_len));
                }
            }
            Err(FsSafeError::PermissionDenied { .. }) => {
                // Another deeper traverse-only ancestor sits below our previous candidate;
                // advance past it too so traversal can proceed strictly handle-relative below it.
                saw_denied_ancestor = true;
                candidate_root = None;
            }
            Err(error) => return Err(map_fs_safe_err(display_path, error)),
        }
    }

    Ok(candidate_root)
}

fn normalize_macos_os_root_symlink_path(path: &Path) -> Cow<'_, Path> {
    if cfg!(target_os = "macos") {
        for (alias, real) in [
            ("/tmp", "/private/tmp"),
            ("/var", "/private/var"),
            ("/etc", "/private/etc"),
        ] {
            if let Ok(rest) = path.strip_prefix(alias) {
                return Cow::Owned(Path::new(real).join(rest));
            }
        }
    }
    Cow::Borrowed(path)
}

fn minimum_anchor_len(segments: &[&OsStr], parent_count: usize, for_write: bool) -> usize {
    let mut anchor_len = 0usize;
    for (idx, segment) in segments.iter().take(parent_count).enumerate() {
        if parent_segment_requires_anchor_fold(segment, for_write) {
            anchor_len = idx.saturating_add(1);
        }
    }
    while anchor_len < parent_count {
        let remaining = segments.get(anchor_len..).unwrap_or(&[]);
        if remaining.len() <= MAX_PATH_DEPTH && rel_path_byte_len(remaining) <= MAX_PATH_BYTES {
            break;
        }
        anchor_len = anchor_len.saturating_add(1);
    }
    anchor_len
}

fn parent_segment_requires_anchor_fold(segment: &OsStr, for_write: bool) -> bool {
    let Some(segment_str) = segment.to_str() else {
        return true;
    };
    if validate_relative_path(segment_str).is_err() {
        return true;
    }
    if for_write && is_reserved_metadata_component(segment_str) {
        return true;
    }
    // Windows runners commonly expose 8.3 short aliases in `%TEMP%` (e.g. `RUNNER~1`);
    // `ConfinedRoot::open` accepts them as the anchor root while rejecting aliases below it.
    cfg!(windows) && segment_str.contains('~')
}

fn rel_path_byte_len(segments: &[&OsStr]) -> usize {
    let mut total = 0usize;
    for (idx, segment) in segments.iter().enumerate() {
        if idx > 0 {
            total = total.saturating_add(1);
        }
        total = total.saturating_add(segment.len());
    }
    total
}

fn build_verified_existing_anchor(
    anchor_base: &Path,
    segments: &[&OsStr],
    target_len: usize,
    display_path: &Path,
) -> Result<(PathBuf, usize), SdkError> {
    let mut prefix = anchor_base.to_path_buf();
    let mut consumed = 0usize;
    for segment in segments.iter().take(target_len) {
        let candidate = prefix.join(segment);
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SdkError::CapabilityDenied(format!(
                        "refusing session archive path `{}` traversing symlinked ancestor `{}`",
                        display_path.display(),
                        candidate.display()
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(SdkError::InvalidArgument(format!(
                        "session archive path `{}` has non-directory ancestor `{}`",
                        display_path.display(),
                        candidate.display()
                    )));
                }
                prefix = candidate;
                consumed = consumed.saturating_add(1);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(SdkError::Internal(format!(
                    "failed to stat archive ancestor directory `{}`: {error}",
                    candidate.display()
                )));
            }
        }
    }
    Ok((prefix, consumed))
}

fn join_confined_rel_path(segments: &[&OsStr], display_path: &Path) -> Result<String, SdkError> {
    let mut rel = String::new();
    for (idx, segment) in segments.iter().enumerate() {
        let part = segment.to_str().ok_or_else(|| {
            SdkError::InvalidArgument(format!(
                "invalid non-UTF-8 session archive path `{}`",
                display_path.display()
            ))
        })?;
        if idx > 0 {
            rel.push('/');
        }
        rel.push_str(part);
    }
    validate_relative_path(&rel).map_err(|error| map_fs_safe_err(display_path, error))?;
    Ok(rel)
}

fn map_fs_safe_err(archive_path: &Path, error: FsSafeError) -> SdkError {
    match error {
        FsSafeError::SymlinkBlocked { .. } | FsSafeError::PathEscape { .. } => {
            SdkError::CapabilityDenied(format!(
                "refusing symlinked or escaping session archive path `{}`",
                archive_path.display()
            ))
        }
        FsSafeError::NotFound { .. } => SdkError::NotFound(format!(
            "session archive `{}` not found",
            archive_path.display()
        )),
        FsSafeError::NotARegularFile { .. }
        | FsSafeError::NotADirectory { .. }
        | FsSafeError::InvalidPath { .. }
        | FsSafeError::AbsolutePathNotAllowed { .. }
        | FsSafeError::PathTraversal { .. }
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

#[cfg(test)]
mod tests;
