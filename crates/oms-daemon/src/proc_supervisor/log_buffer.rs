//! Bounded rotating log buffer with atomic private file creation, symlink refusal, and
//! Windows-safe log rotation.

use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{ErrorKind, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
};

use oms_platform_user::private;
use regex::Regex;

use crate::{
    error::DaemonError,
    proc_supervisor::{
        MAX_IN_MEMORY_LOG_BYTES, MAX_IN_MEMORY_LOG_LINES, MAX_LOG_QUERY_LINES,
        MAX_SINGLE_LOG_LINE_BYTES, MAX_UNIT_LOG_BYTES, truncate_utf8,
    },
};

const ACTIVE_LOG_FILENAME: &str = "output.log";
const PREVIOUS_LOG_FILENAME: &str = "output.previous.log";

/// Open or create a private regular file without following symlinks and verify regular-file
/// semantics and ownership on the open descriptor.
pub(crate) fn open_private_regular_file(path: &Path) -> Result<File, DaemonError> {
    match private::create_new_file(path) {
        Ok(file) => {
            verify_open_regular_file(path, &file)?;
            return Ok(file);
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(DaemonError::Io(format!(
                "failed to create private file `{}`: {error}",
                path.display()
            )));
        }
    }

    let path_meta = std::fs::symlink_metadata(path).map_err(|error| {
        DaemonError::Io(format!(
            "failed to inspect `{}` before opening: {error}",
            path.display()
        ))
    })?;
    if path_meta.file_type().is_symlink() {
        return Err(DaemonError::Io(format!(
            "refusing to open symlink `{}`",
            path.display()
        )));
    }
    if !path_meta.is_file() {
        return Err(DaemonError::Io(format!(
            "refusing to open non-regular file `{}`",
            path.display()
        )));
    }

    let file = open_existing_nofollow(path)?;
    verify_open_regular_file(path, &file)?;
    private::restrict_existing(path).map_err(|error| {
        DaemonError::Io(format!(
            "failed to enforce private permissions on `{}`: {error}",
            path.display()
        ))
    })?;
    verify_same_inode(path, &file)?;
    Ok(file)
}

#[cfg(unix)]
fn open_existing_nofollow(path: &Path) -> Result<File, DaemonError> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            DaemonError::Io(format!(
                "failed to open `{}` without following symlinks: {error}",
                path.display()
            ))
        })
}

#[cfg(windows)]
fn open_existing_nofollow(path: &Path) -> Result<File, DaemonError> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|error| {
            DaemonError::Io(format!(
                "failed to open `{}` without following reparse points: {error}",
                path.display()
            ))
        })
}

#[cfg(not(any(unix, windows)))]
fn open_existing_nofollow(path: &Path) -> Result<File, DaemonError> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|error| DaemonError::Io(format!("failed to open `{}`: {error}", path.display())))
}

fn verify_open_regular_file(path: &Path, file: &File) -> Result<(), DaemonError> {
    let meta = file.metadata().map_err(|error| {
        DaemonError::Io(format!(
            "failed to read descriptor metadata for `{}`: {error}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(DaemonError::Io(format!(
            "refusing symlink descriptor `{}`",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(DaemonError::Io(format!(
            "refusing non-regular file descriptor `{}`",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn verify_same_inode(path: &Path, file: &File) -> Result<(), DaemonError> {
    use std::os::unix::fs::MetadataExt;

    let open_meta = file.metadata().map_err(|error| {
        DaemonError::Io(format!(
            "failed to stat open handle for `{}`: {error}",
            path.display()
        ))
    })?;
    let path_meta = std::fs::symlink_metadata(path).map_err(|error| {
        DaemonError::Io(format!(
            "failed to re-stat `{}` after permission check: {error}",
            path.display()
        ))
    })?;
    if path_meta.file_type().is_symlink()
        || open_meta.dev() != path_meta.dev()
        || open_meta.ino() != path_meta.ino()
    {
        return Err(DaemonError::Io(format!(
            "path `{}` changed concurrently while opening",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as on Unix where inode verification can return DaemonError"
)]
fn verify_same_inode(_path: &Path, _file: &File) -> Result<(), DaemonError> {
    Ok(())
}

fn reject_ancestor_symlinks_and_parent_traversal(dir: &Path) -> Result<(), DaemonError> {
    if dir.as_os_str().is_empty() {
        return Err(DaemonError::InvalidArgument(
            "unit log directory must not be empty".to_owned(),
        ));
    }
    let mut prefix = PathBuf::new();
    for component in dir.components() {
        if matches!(component, Component::ParentDir) {
            return Err(DaemonError::Io(format!(
                "refusing parent traversal in unit log directory `{}`",
                dir.display()
            )));
        }
        prefix.push(component.as_os_str());
        if matches!(component, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        #[cfg(target_os = "macos")]
        if matches!(prefix.to_str(), Some("/tmp" | "/var" | "/etc")) {
            continue;
        }
        match std::fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(DaemonError::Io(format!(
                        "refusing to traverse symlinked ancestor `{}` for unit log directory `{}`",
                        prefix.display(),
                        dir.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(DaemonError::Io(format!(
                        "unit log directory component `{}` is not a directory",
                        prefix.display()
                    )));
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(DaemonError::Io(format!(
                    "failed to inspect unit log ancestor `{}`: {error}",
                    prefix.display()
                )));
            }
        }
    }
    Ok(())
}

fn ensure_non_symlink_dir(dir: &Path) -> Result<(), DaemonError> {
    reject_ancestor_symlinks_and_parent_traversal(dir)?;
    let meta = std::fs::symlink_metadata(dir).map_err(|error| {
        DaemonError::Io(format!(
            "failed to inspect log directory `{}`: {error}",
            dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(DaemonError::Io(format!(
            "refusing non-directory or symlinked log directory `{}`",
            dir.display()
        )));
    }
    Ok(())
}

fn ensure_optional_regular_file(path: &Path) -> Result<bool, DaemonError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DaemonError::Io(format!(
                    "refusing symlinked unit log `{}`",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(DaemonError::Io(format!(
                    "refusing non-regular unit log `{}`",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(DaemonError::Io(format!(
            "failed to inspect unit log `{}`: {error}",
            path.display()
        ))),
    }
}

fn open_active_log_for_append(dir: &Path) -> Result<(File, usize), DaemonError> {
    ensure_non_symlink_dir(dir)?;
    let previous = dir.join(PREVIOUS_LOG_FILENAME);
    let _prev_exists = ensure_optional_regular_file(&previous)?;

    let active = dir.join(ACTIVE_LOG_FILENAME);
    let mut file = open_private_regular_file(&active)?;
    let end_offset = file.seek(SeekFrom::End(0)).map_err(|error| {
        DaemonError::Io(format!(
            "failed to seek unit log `{}` to end: {error}",
            active.display()
        ))
    })?;
    let current_bytes = usize::try_from(end_offset).unwrap_or(usize::MAX);
    Ok((file, current_bytes))
}

/// Bounded rotating log buffer maintaining an in-memory tail ring plus optional `0600` rotating
/// disk files (`output.log` and `output.previous.log`) capped strictly at `max_total_bytes`
/// (default [`MAX_UNIT_LOG_BYTES`] = 25 MiB, `CS-37`).
pub struct RotatingLogBuffer {
    max_file_bytes: usize,
    lines: VecDeque<String>,
    in_memory_bytes: usize,
    total_bytes_written: u64,
    log_dir: Option<PathBuf>,
    current_file: Option<File>,
    current_file_bytes: usize,
    last_disk_error: Option<String>,
}

impl RotatingLogBuffer {
    /// Construct a rotating log buffer bounded at `max_total_bytes` across current + previous
    /// files (clamped to `2..=MAX_UNIT_LOG_BYTES`).
    pub fn new(log_dir: Option<PathBuf>, max_total_bytes: usize) -> Result<Self, DaemonError> {
        let clamped_total = max_total_bytes.clamp(2, MAX_UNIT_LOG_BYTES);
        let max_file_bytes = (clamped_total / 2).max(1);
        let (current_file, current_file_bytes) = match &log_dir {
            Some(dir) => {
                reject_ancestor_symlinks_and_parent_traversal(dir)?;
                private::create_dir_all(dir).map_err(|error| {
                    DaemonError::Io(format!(
                        "failed to create private unit log directory `{}`: {error}",
                        dir.display()
                    ))
                })?;
                ensure_non_symlink_dir(dir)?;
                private::restrict_existing(dir).map_err(|error| {
                    DaemonError::Io(format!(
                        "failed to enforce private permissions on unit log directory `{}`: {error}",
                        dir.display()
                    ))
                })?;
                let (file, existing_bytes) = open_active_log_for_append(dir)?;
                (Some(file), existing_bytes)
            }
            None => (None, 0),
        };
        Ok(Self {
            max_file_bytes,
            lines: VecDeque::new(),
            in_memory_bytes: 0,
            total_bytes_written: 0,
            log_dir,
            current_file,
            current_file_bytes,
            last_disk_error: None,
        })
    }

    /// Append one output line, rotating disk logs whenever `output.log` reaches half of the
    /// total budget so `output.log + output.previous.log <= max_total_bytes`.
    ///
    /// Always updates the bounded in-memory ring; returns any disk persistence/rotation failure
    /// instead of silently discarding it.
    pub fn try_push_line(&mut self, raw_line: &str) -> Result<(), DaemonError> {
        let line = truncate_utf8(raw_line, MAX_SINGLE_LOG_LINE_BYTES);
        let line_bytes_with_nl = line.len().saturating_add(1);
        self.total_bytes_written = self
            .total_bytes_written
            .saturating_add(u64::try_from(line_bytes_with_nl).unwrap_or(u64::MAX));

        while self.lines.len() >= MAX_IN_MEMORY_LOG_LINES
            || self.in_memory_bytes.saturating_add(line.len()) > MAX_IN_MEMORY_LOG_BYTES
        {
            let Some(evicted) = self.lines.pop_front() else {
                break;
            };
            self.in_memory_bytes = self.in_memory_bytes.saturating_sub(evicted.len());
        }
        self.in_memory_bytes = self.in_memory_bytes.saturating_add(line.len());
        self.lines.push_back(line.clone());

        if self.log_dir.is_some() {
            if let Err(error) = self.write_to_rotating_file(&line) {
                self.last_disk_error = Some(error.to_string());
                return Err(error);
            }
            self.last_disk_error = None;
        }
        Ok(())
    }

    /// Append one output line, recording any disk persistence failure in [`Self::last_disk_error`].
    pub fn push_line(&mut self, raw_line: &str) {
        if let Err(error) = self.try_push_line(raw_line) {
            self.last_disk_error = Some(error.to_string());
        }
    }

    /// Most recent disk persistence or rotation error, cleared once a subsequent write succeeds.
    pub fn last_disk_error(&self) -> Option<&str> {
        self.last_disk_error.as_deref()
    }

    /// Release any open disk log file handle once a supervised unit has settled cleanly.
    pub(crate) fn close_disk_handle(&mut self) {
        self.current_file = None;
    }

    fn write_to_rotating_file(&mut self, line: &str) -> Result<(), DaemonError> {
        if self.current_file.is_none() {
            if let Some(dir) = self.log_dir.as_deref() {
                let (file, existing_bytes) = open_active_log_for_append(dir)?;
                self.current_file = Some(file);
                self.current_file_bytes = existing_bytes;
            }
        }

        let write_len = line.len().saturating_add(1);
        if self.current_file_bytes.saturating_add(write_len) > self.max_file_bytes {
            self.rotate_disk_file()?;
        }

        let Some(file) = self.current_file.as_mut() else {
            return Err(DaemonError::Io(
                "unit log file handle unavailable after rotation".to_owned(),
            ));
        };
        if let Err(error) = file
            .write_all(line.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
        {
            self.current_file = None;
            return Err(DaemonError::Io(format!(
                "failed to write unit log line: {error}"
            )));
        }
        self.current_file_bytes = self.current_file_bytes.saturating_add(write_len);
        Ok(())
    }

    fn rotate_disk_file(&mut self) -> Result<(), DaemonError> {
        let Some(dir) = self.log_dir.clone() else {
            return Ok(());
        };
        // Drop current handle before renaming (required on Windows).
        self.current_file = None;

        ensure_non_symlink_dir(&dir)?;
        let active = dir.join(ACTIVE_LOG_FILENAME);
        let previous = dir.join(PREVIOUS_LOG_FILENAME);

        let active_exists = ensure_optional_regular_file(&active)?;
        let _previous_exists = ensure_optional_regular_file(&previous)?;

        // Replace `output.previous.log` atomically via `oms_platform_user::rename` (which uses
        // `MOVEFILE_REPLACE_EXISTING` + open-file retry on Windows) without pre-unlinking
        // `output.previous.log`, so a failed rename never loses the prior rotated log.
        if active_exists {
            oms_platform_user::rename(&active, &previous).map_err(|error| {
                DaemonError::Io(format!(
                    "failed to rotate `{}` to `{}`: {error}",
                    active.display(),
                    previous.display()
                ))
            })?;
        }

        let fresh = private::create_new_file(&active).map_err(|error| {
            DaemonError::Io(format!(
                "failed to create rotated private unit log `{}`: {error}",
                active.display()
            ))
        })?;
        verify_open_regular_file(&active, &fresh)?;
        oms_platform_user::sync_directory(&dir).map_err(|error| {
            DaemonError::Io(format!(
                "failed to sync rotated unit log directory `{}`: {error}",
                dir.display()
            ))
        })?;

        self.current_file = Some(fresh);
        self.current_file_bytes = 0;
        Ok(())
    }

    /// Return up to `max_lines` (capped at [`MAX_LOG_QUERY_LINES`]) recent log lines, optionally
    /// filtered by a bounded regex `grep`.
    pub fn tail_lines(&self, max_lines: usize, grep: Option<&Regex>) -> Vec<String> {
        let limit = max_lines.clamp(1, MAX_LOG_QUERY_LINES);
        let mut matched: Vec<String> = self
            .lines
            .iter()
            .filter(|line| grep.is_none_or(|pattern| pattern.is_match(line)))
            .cloned()
            .collect();
        if matched.len() > limit {
            let start = matched.len().saturating_sub(limit);
            matched = matched.split_off(start);
        }
        matched
    }

    /// Total bytes written across the unit's lifetime (including rotated bytes).
    pub const fn total_bytes_written(&self) -> u64 {
        self.total_bytes_written
    }

    /// Current byte size tracked on the active `output.log` file.
    pub const fn current_file_bytes(&self) -> usize {
        self.current_file_bytes
    }
}
