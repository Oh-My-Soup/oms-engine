//! Confined `fs_stat`, `fs_glob`, and `fs_grep` implementations over [`BrokeredRoot`] using
//! [`oms_platform_fs_safe::ConfinedRoot`] recursive walk and non-backtracking glob matching.

use std::time::UNIX_EPOCH;

use oms_contracts::RelativeResourcePath;
use oms_platform_fs_safe::{
    DEFAULT_WALK_MAX_DEPTH, DEFAULT_WALK_MAX_ENTRIES, EntryKind, FsSafeError, WalkConfig,
    glob_match,
};
use oms_sdk::{
    HostFsEntryKind, HostFsGlobEntry, HostFsGlobRequest, HostFsGlobResponse, HostFsGrepMatch,
    HostFsGrepRequest, HostFsGrepResponse, HostFsStatRequest, HostFsStatResponse, SdkError,
};
use regex::RegexBuilder;

use super::{BrokeredRoot, map_fs_safe_error};

/// Hard upper bound on `fs_glob` results per call (`CS-37`).
pub const MAX_GLOB_RESULTS: usize = 2_000;

/// Hard upper bound on `fs_grep` matches per call (`CS-37`).
pub const MAX_GREP_MATCHES: usize = 1_000;

/// Hard upper bound on files scanned per `fs_grep` call (`CS-37`).
pub const MAX_GREP_FILES_SCANNED: usize = 5_000;

/// Default per-file byte limit for `fs_grep` (`1 MiB`, `CS-37`).
pub const DEFAULT_GREP_MAX_FILE_BYTES: usize = 1024 * 1024;

/// Maximum UTF-8 bytes returned for one `fs_grep` matched line (`CS-37`).
const MAX_GREP_LINE_BYTES: usize = 2_048;

/// Maximum compiled regex size to prevent regex `DoS` (`1 MiB`, `CS-37`).
const MAX_GREP_REGEX_SIZE_BYTES: usize = 1024 * 1024;

pub(super) fn stat_under_root(
    root: &BrokeredRoot,
    req: &HostFsStatRequest,
) -> Result<HostFsStatResponse, SdkError> {
    if req.relative_path.is_root() {
        return Ok(HostFsStatResponse {
            exists: true,
            kind: Some(HostFsEntryKind::Directory),
            byte_size: 0,
            readonly: !root.allow_write,
            modified_unix_ms: None,
        });
    }

    let rel = req.relative_path.as_str();
    match root.confined_root.stat_entry(rel) {
        Ok(info) => {
            let kind = map_entry_kind(info.kind);
            let mut readonly = !root.allow_write;
            let mut modified_unix_ms = None;
            if info.kind == EntryKind::File {
                if let Ok(file) = root.confined_root.open_file_readonly(rel) {
                    if let Ok(meta) = file.metadata() {
                        readonly = readonly || meta.permissions().readonly();
                        modified_unix_ms = meta
                            .modified()
                            .ok()
                            .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
                            .map(|dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX));
                    }
                }
            }
            Ok(HostFsStatResponse {
                exists: true,
                kind: Some(kind),
                byte_size: info.size_bytes.unwrap_or(0),
                readonly,
                modified_unix_ms,
            })
        }
        Err(FsSafeError::NotFound { .. }) => Ok(HostFsStatResponse {
            exists: false,
            kind: None,
            byte_size: 0,
            readonly: !root.allow_write,
            modified_unix_ms: None,
        }),
        Err(err) => Err(map_fs_safe_error(err)),
    }
}

pub(super) fn glob_under_root(
    root: &BrokeredRoot,
    req: &HostFsGlobRequest,
) -> Result<HostFsGlobResponse, SdkError> {
    let pattern = req.pattern.trim();
    if pattern.is_empty() {
        return Err(SdkError::InvalidArgument(
            "fs_glob pattern must not be empty".to_owned(),
        ));
    }

    let max_results = (req.max_results as usize).min(MAX_GLOB_RESULTS);
    if max_results == 0 {
        return Ok(HostFsGlobResponse {
            entries: Vec::new(),
            truncated: false,
            skipped_entries: 0,
        });
    }

    let walk_cfg = WalkConfig {
        max_depth: DEFAULT_WALK_MAX_DEPTH,
        max_entries: DEFAULT_WALK_MAX_ENTRIES,
        follow_symlinks: false,
        include_hidden: req.include_hidden,
        exclude_patterns: Vec::new(),
        respect_gitignore_names: true,
    };
    let anchor = req.relative_path.as_str();
    let report = root
        .confined_root
        .walk_confined_from(anchor, &walk_cfg)
        .map_err(map_fs_safe_error)?;

    let skipped_entries = u64::try_from(
        report
            .problems
            .len()
            .saturating_add(report.omitted_problems),
    )
    .unwrap_or(u64::MAX);
    let mut entries = Vec::new();
    let mut truncated = report.truncated;

    for walk_entry in report.entries {
        let Some(relative_to_anchor) = strip_anchor_prefix(&walk_entry.rel_path, anchor) else {
            continue;
        };
        if !glob_match(pattern, relative_to_anchor) {
            continue;
        }
        if entries.len() >= max_results {
            truncated = true;
            break;
        }
        let Ok(validated_path) = RelativeResourcePath::parse(&walk_entry.rel_path) else {
            continue;
        };
        entries.push(HostFsGlobEntry {
            relative_path: validated_path,
            kind: map_entry_kind(walk_entry.file_type),
            byte_size: walk_entry.byte_len,
        });
    }

    Ok(HostFsGlobResponse {
        entries,
        truncated,
        skipped_entries,
    })
}

pub(super) fn grep_under_root(
    root: &BrokeredRoot,
    req: &HostFsGrepRequest,
) -> Result<HostFsGrepResponse, SdkError> {
    if req.pattern.is_empty() {
        return Err(SdkError::InvalidArgument(
            "fs_grep pattern must not be empty".to_owned(),
        ));
    }

    let max_matches = (req.max_matches as usize).min(MAX_GREP_MATCHES);
    if max_matches == 0 {
        return Ok(HostFsGrepResponse {
            matches: Vec::new(),
            truncated: false,
            files_scanned: 0,
            skipped_entries: 0,
        });
    }

    let max_file_bytes = req
        .max_file_bytes
        .map_or(DEFAULT_GREP_MAX_FILE_BYTES, |val| {
            usize::try_from(val).unwrap_or(usize::MAX)
        })
        .min(root.max_read_bytes)
        .min(DEFAULT_GREP_MAX_FILE_BYTES);

    let matcher = GrepMatcher::compile(&req.pattern, req.regex, req.case_insensitive)?;

    let mut hits = Vec::new();
    let mut files_scanned: u64 = 0;
    let mut truncated = false;

    // Validate non-root target up front so missing paths return `NotFound` and single-file
    // targets scan directly without walking sibling directories.
    if !req.relative_path.is_root() {
        let info = root
            .confined_root
            .stat_entry(req.relative_path.as_str())
            .map_err(map_fs_safe_error)?;
        if info.kind == EntryKind::File {
            let mut skipped_entries = 0;
            if info.size_bytes.unwrap_or(0) <= (max_file_bytes as u64) {
                match scan_single_file(
                    root,
                    &req.relative_path,
                    max_file_bytes,
                    &matcher,
                    max_matches,
                    &mut hits,
                )? {
                    ScanFileOutcome::Scanned { hit_limit } => {
                        files_scanned = 1;
                        truncated = hit_limit;
                    }
                    ScanFileOutcome::SkippedUnreadable => {
                        skipped_entries = 1;
                    }
                    ScanFileOutcome::SkippedNonText => {
                        files_scanned = 1;
                    }
                }
            }
            return Ok(HostFsGrepResponse {
                matches: hits,
                truncated,
                files_scanned,
                skipped_entries,
            });
        }
    }

    let walk_cfg = WalkConfig {
        max_depth: DEFAULT_WALK_MAX_DEPTH,
        max_entries: DEFAULT_WALK_MAX_ENTRIES,
        follow_symlinks: false,
        include_hidden: false,
        exclude_patterns: Vec::new(),
        respect_gitignore_names: true,
    };
    let anchor = req.relative_path.as_str();
    let report = root
        .confined_root
        .walk_confined_from(anchor, &walk_cfg)
        .map_err(map_fs_safe_error)?;
    truncated |= report.truncated;
    let mut skipped_entries = u64::try_from(
        report
            .problems
            .len()
            .saturating_add(report.omitted_problems),
    )
    .unwrap_or(u64::MAX);

    let path_glob = req
        .path_glob
        .as_deref()
        .map(str::trim)
        .filter(|glob_str| !glob_str.is_empty());

    for walk_entry in report.entries {
        if walk_entry.file_type != EntryKind::File {
            continue;
        }
        let Some(rel_under_anchor) = strip_anchor_prefix(&walk_entry.rel_path, anchor) else {
            continue;
        };
        if let Some(glob_pat) = path_glob {
            let basename = rel_under_anchor
                .rsplit_once('/')
                .map_or(rel_under_anchor, |(_, name)| name);
            if !glob_match(glob_pat, rel_under_anchor) && !glob_match(glob_pat, basename) {
                continue;
            }
        }
        if walk_entry.byte_len > (max_file_bytes as u64) {
            continue;
        }
        if files_scanned >= (MAX_GREP_FILES_SCANNED as u64) {
            truncated = true;
            break;
        }
        let Ok(rel_path) = RelativeResourcePath::parse(&walk_entry.rel_path) else {
            continue;
        };
        match scan_single_file(
            root,
            &rel_path,
            max_file_bytes,
            &matcher,
            max_matches,
            &mut hits,
        )? {
            ScanFileOutcome::Scanned { hit_limit } => {
                files_scanned = files_scanned.saturating_add(1);
                if hit_limit {
                    truncated = true;
                    break;
                }
            }
            ScanFileOutcome::SkippedUnreadable => {
                skipped_entries = skipped_entries.saturating_add(1);
            }
            ScanFileOutcome::SkippedNonText => {
                files_scanned = files_scanned.saturating_add(1);
            }
        }
    }

    Ok(HostFsGrepResponse {
        matches: hits,
        truncated,
        files_scanned,
        skipped_entries,
    })
}

enum ScanFileOutcome {
    Scanned { hit_limit: bool },
    SkippedUnreadable,
    SkippedNonText,
}

fn scan_single_file(
    root: &BrokeredRoot,
    rel_path: &RelativeResourcePath,
    max_file_bytes: usize,
    matcher: &GrepMatcher,
    max_matches: usize,
    out: &mut Vec<HostFsGrepMatch>,
) -> Result<ScanFileOutcome, SdkError> {
    let read = match root
        .confined_root
        .read_file_bounded(rel_path.as_str(), max_file_bytes)
    {
        Ok(bounded) => bounded,
        // Skip files that disappeared, are not regular files, became unreadable, or were swapped
        // to symlinks during traversal so remaining files still report matches (`CS-33`).
        Err(
            FsSafeError::NotFound { .. }
            | FsSafeError::NotARegularFile { .. }
            | FsSafeError::PermissionDenied { .. }
            | FsSafeError::SymlinkBlocked { .. },
        ) => {
            return Ok(ScanFileOutcome::SkippedUnreadable);
        }
        Err(err) => return Err(map_fs_safe_error(err)),
    };
    if read.bytes.contains(&0) {
        // Skip binary files cleanly.
        return Ok(ScanFileOutcome::SkippedNonText);
    }
    let Ok(text) = std::str::from_utf8(&read.bytes) else {
        return Ok(ScanFileOutcome::SkippedNonText);
    };

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        let Some(col) = matcher.find_column(line) else {
            continue;
        };
        if out.len() >= max_matches {
            return Ok(ScanFileOutcome::Scanned { hit_limit: true });
        }
        out.push(HostFsGrepMatch {
            relative_path: rel_path.clone(),
            line_number: (line_idx as u64).saturating_add(1),
            column: u32::try_from(col).ok(),
            line_text: truncate_utf8(line, MAX_GREP_LINE_BYTES),
        });
    }
    Ok(ScanFileOutcome::Scanned { hit_limit: false })
}

enum GrepMatcher {
    Literal {
        needle: String,
        case_insensitive: bool,
    },
    Regex(regex::Regex),
}

impl GrepMatcher {
    fn compile(pattern: &str, is_regex: bool, case_insensitive: bool) -> Result<Self, SdkError> {
        if !is_regex {
            let needle = if case_insensitive {
                pattern.to_lowercase()
            } else {
                pattern.to_owned()
            };
            return Ok(Self::Literal {
                needle,
                case_insensitive,
            });
        }
        let compiled = RegexBuilder::new(pattern)
            .case_insensitive(case_insensitive)
            .size_limit(MAX_GREP_REGEX_SIZE_BYTES)
            .dfa_size_limit(MAX_GREP_REGEX_SIZE_BYTES)
            .build()
            .map_err(|err| SdkError::InvalidArgument(format!("invalid fs_grep regex: {err}")))?;
        Ok(Self::Regex(compiled))
    }

    fn find_column(&self, line: &str) -> Option<usize> {
        match self {
            Self::Literal {
                needle,
                case_insensitive: false,
            } => line.find(needle.as_str()),
            Self::Literal {
                needle,
                case_insensitive: true,
            } => line.to_lowercase().find(needle.as_str()),
            Self::Regex(regex) => regex.find(line).map(|found| found.start()),
        }
    }
}

fn strip_anchor_prefix<'path>(rel_path: &'path str, anchor: &str) -> Option<&'path str> {
    if anchor.is_empty() {
        return Some(rel_path);
    }
    rel_path
        .strip_prefix(anchor)
        .and_then(|rest| rest.strip_prefix('/'))
}

const fn map_entry_kind(kind: EntryKind) -> HostFsEntryKind {
    match kind {
        EntryKind::File => HostFsEntryKind::File,
        EntryKind::Directory => HostFsEntryKind::Directory,
        EntryKind::Symlink => HostFsEntryKind::Symlink,
        EntryKind::Other => HostFsEntryKind::Other,
    }
}

fn truncate_utf8(line: &str, max_bytes: usize) -> String {
    if line.len() <= max_bytes {
        return line.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !line.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    line.get(..end).unwrap_or_default().to_owned()
}
