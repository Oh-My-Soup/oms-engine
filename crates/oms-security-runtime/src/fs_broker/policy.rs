//! Multi-root registration policy enforcing `$HOME` protection, canonical symlink validation,
//! protected data directory exclusion, and `R13` default-deny read-only defaults.

use std::{
    fs,
    path::{Component, Path, PathBuf},
};

use oms_platform_user::{canonicalize, home_dir, shell_path};
use oms_sdk::SdkError;

use super::{DEFAULT_MAX_LIST_ENTRIES, DEFAULT_MAX_READ_BYTES};

/// Default [`oms_contracts::ResourceHandleId`] name for the primary workspace root.
pub const DEFAULT_WORKSPACE_HANDLE: &str = "workspace";

/// Hard upper bound on repeatable extra root directories (`--add-dir`) registered on one
/// [`super::ConfinedFsCapBroker`] (`CS-37`).
pub const MAX_EXTRA_ROOTS: usize = 32;

/// Security and resource-cap policy applied when registering workspace or `--add-dir` roots
/// onto [`super::ConfinedFsCapBroker`].
///
/// Defaults strictly enforce `R13` fail-closed boundaries:
/// - `allow_write == false` (read-only unless explicitly opted in)
/// - `protected_home_dir` populated from the active user home directory
/// - symlinks at the root path itself are rejected before canonicalization
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootRegistrationPolicy {
    /// Protected user home directory (rejects registering `$HOME`, any ancestor containing
    /// `$HOME`, or `$HOME/.oms` credential/grant directories).
    pub protected_home_dir: Option<PathBuf>,
    /// Additional protected directories (such as OMS `--data-dir`) that no brokered root may
    /// overlap or contain.
    pub protected_data_dirs: Vec<PathBuf>,
    /// Whether the registered root permits writes/removes/renames (`false` = read-only default).
    pub allow_write: bool,
    /// Per-call read byte cap enforced on the root.
    pub max_read_bytes: usize,
    /// Per-call directory listing entry cap enforced on the root.
    pub max_list_entries: usize,
    /// Per-call write byte cap when `allow_write` is `true`.
    pub max_write_bytes: usize,
}

impl Default for RootRegistrationPolicy {
    fn default() -> Self {
        Self::with_system_home_protection()
    }
}

impl RootRegistrationPolicy {
    /// Construct a default read-only registration policy protecting the active OS `$HOME`.
    pub fn with_system_home_protection() -> Self {
        Self {
            protected_home_dir: home_dir(),
            protected_data_dirs: Vec::new(),
            allow_write: false,
            max_read_bytes: DEFAULT_MAX_READ_BYTES,
            max_list_entries: DEFAULT_MAX_LIST_ENTRIES,
            max_write_bytes: 0,
        }
    }

    /// Override the protected `$HOME` directory explicitly (useful for deterministic testing).
    pub fn with_protected_home_dir(mut self, home: impl Into<PathBuf>) -> Self {
        self.protected_home_dir = Some(home.into());
        self
    }

    /// Disable `$HOME` protection only for isolated synthetic tests without a home directory.
    pub fn without_home_protection(mut self) -> Self {
        self.protected_home_dir = None;
        self
    }

    /// Add a protected data/credential directory that must not overlap any registered root.
    pub fn with_protected_data_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.protected_data_dirs.push(dir.into());
        self
    }

    /// Opt this registration policy into bounded write capability (`max_write_bytes > 0`).
    pub const fn with_write_enabled(mut self, max_write_bytes: usize) -> Self {
        self.allow_write = max_write_bytes > 0;
        self.max_write_bytes = max_write_bytes;
        self
    }

    /// Override per-call read/list limits.
    pub const fn with_read_list_limits(
        mut self,
        max_read_bytes: usize,
        max_list_entries: usize,
    ) -> Self {
        self.max_read_bytes = max_read_bytes;
        self.max_list_entries = max_list_entries;
        self
    }
}

/// Validate a candidate root directory fail-closed before opening a [`oms_platform_fs_safe::ConfinedRoot`]:
///
/// 1. Rejects symlinked root paths via `symlink_metadata` (cannot disguise `$HOME` or `/etc` as a symlink).
/// 2. Rejects non-directories or missing paths.
/// 3. Canonicalizes the directory and rejects:
///    - `$HOME` itself or any ancestor directory containing `$HOME` (e.g. `/home`, `/`)
///    - `$HOME/.oms` (or any subdirectory inside `$HOME/.oms`, protecting OMS credentials/grants)
///    - any overlap with [`RootRegistrationPolicy::protected_data_dirs`] (either containing or inside).
pub(super) fn validate_root_directory(
    dir: &Path,
    policy: &RootRegistrationPolicy,
) -> Result<PathBuf, SdkError> {
    // Strip trailing slashes and `.` segments so Unix `symlink_metadata` inspects the symlink
    // entry itself rather than traversing through it (`/tmp/link/` or `/tmp/link/.`).
    let inspect_path: PathBuf = dir.components().collect();
    let meta = fs::symlink_metadata(&inspect_path).map_err(|err| {
        SdkError::CapabilityDenied(format!(
            "cannot inspect root directory `{}`: {err}",
            dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() || fs::read_link(&inspect_path).is_ok() {
        return Err(SdkError::CapabilityDenied(format!(
            "refusing symlinked root directory `{}`",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(SdkError::InvalidArgument(format!(
            "root path `{}` is not a directory",
            dir.display()
        )));
    }

    let dir_canon = canonicalize(&inspect_path).map_err(|err| {
        SdkError::CapabilityDenied(format!(
            "cannot canonicalize root directory `{}`: {err}",
            dir.display()
        ))
    })?;

    if let Some(home) = &policy.protected_home_dir {
        let home_canon = canonicalize_existing_or_ancestor(home);
        if home_canon.starts_with(&dir_canon) {
            return Err(SdkError::CapabilityDenied(format!(
                "refusing root `{}` because it is or contains protected home directory `{}`",
                dir.display(),
                home.display()
            )));
        }
        let oms_dir = home_canon.join(".oms");
        if dir_canon.starts_with(&oms_dir) {
            return Err(SdkError::CapabilityDenied(format!(
                "refusing root `{}` inside protected OMS state directory `{}`",
                dir.display(),
                oms_dir.display()
            )));
        }
    }

    for protected in &policy.protected_data_dirs {
        let protected_canon = canonicalize_existing_or_ancestor(protected);
        if protected_canon.starts_with(&dir_canon) || dir_canon.starts_with(&protected_canon) {
            return Err(SdkError::CapabilityDenied(format!(
                "refusing root `{}` because it overlaps protected data directory `{}`",
                dir.display(),
                protected.display()
            )));
        }
    }

    Ok(dir_canon)
}

/// Canonicalize `path` with [`oms_platform_user::canonicalize`] (resolving symlinks and stripping
/// Windows `\\?\` verbatim prefixes), or when `path` does not yet exist on disk, canonicalize its
/// longest existing ancestor and replay the remaining non-existent components with `.` and `..`
/// normalized.
fn canonicalize_existing_or_ancestor(path: &Path) -> PathBuf {
    if let Ok(canon) = canonicalize(path) {
        return canon;
    }

    let absolute = if path.is_absolute() {
        shell_path(path)
    } else if let Ok(cwd) = std::env::current_dir() {
        shell_path(&cwd.join(path))
    } else {
        shell_path(path)
    };

    if let Ok(canon) = canonicalize(&absolute) {
        return canon;
    }

    let mut remaining: Vec<Component<'_>> = absolute.components().collect();
    let mut missing_suffix: Vec<Component<'_>> = Vec::new();
    while let Some(tail) = remaining.pop() {
        missing_suffix.push(tail);
        if remaining.is_empty() {
            break;
        }
        let candidate: PathBuf = remaining.iter().collect();
        if let Ok(canon) = canonicalize(&candidate) {
            return replay_components(canon, missing_suffix.into_iter().rev());
        }
    }

    replay_components(PathBuf::new(), absolute.components())
}

fn replay_components<'path>(
    mut base: PathBuf,
    components: impl IntoIterator<Item = Component<'path>>,
) -> PathBuf {
    for comp in components {
        match comp {
            Component::Prefix(prefix) => base.push(prefix.as_os_str()),
            Component::RootDir => base.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                base.pop();
            }
            Component::Normal(part) => base.push(part),
        }
    }
    shell_path(&base)
}
