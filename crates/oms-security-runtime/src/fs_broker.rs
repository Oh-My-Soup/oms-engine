//! Dispatch-time revalidating filesystem capability broker
//! (RFC-0001 §4.3, R13, B3, Scenarios 7 & 10).
//!
//! Every call of the [`HostCapProxy`]:
//! 1. Revalidates `(lease_epoch, policy_epoch, capability_epoch)` against [`LiveEpochFence`]
//!    directly **before** touching the filesystem (`SdkError::StaleEpoch` on mismatch).
//! 2. Resolves the opaque [`ResourceHandleId`] against the broker's registered open
//!    [`ConfinedRoot`] handles (`SdkError::CapabilityDenied` on unknown or revoked handles).
//! 3. Delegates directly to [`ConfinedRoot`], which stays below the open root directory and follows
//!    no links, on Linux, macOS and Windows, clamping `max_bytes` and `max_entries` to broker limits.
//!    Writes, removals and renames also need a root that was opened for them.

mod policy;
mod search;

use std::{
    collections::HashMap,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{Arc, PoisonError, RwLock},
};

use async_trait::async_trait;
use oms_contracts::{CapabilityEpoch, LeaseEpoch, PolicyEpoch, ResourceHandleId};
use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError};
use oms_sdk::{
    HostCapProxy, HostFsDirEntry, HostFsGlobRequest, HostFsGlobResponse, HostFsGrepRequest,
    HostFsGrepResponse, HostFsListRequest, HostFsListResponse, HostFsReadRequest,
    HostFsReadResponse, HostFsRemoveRequest, HostFsRenameRequest, HostFsStatRequest,
    HostFsStatResponse, HostFsWriteRequest, HostFsWriteResponse, SdkError,
};

use self::{
    policy::validate_root_directory,
    search::{glob_under_root, grep_under_root, stat_under_root},
};
pub use self::{
    policy::{DEFAULT_WORKSPACE_HANDLE, MAX_EXTRA_ROOTS, RootRegistrationPolicy},
    search::{
        DEFAULT_GREP_MAX_FILE_BYTES, MAX_GLOB_RESULTS, MAX_GREP_FILES_SCANNED, MAX_GREP_MATCHES,
    },
};
use crate::epochs::LiveEpochFence;

/// Default per-call read byte cap enforced by [`BrokeredRoot`].
pub const DEFAULT_MAX_READ_BYTES: usize = 1024 * 1024;

/// Default per-call directory listing entry cap enforced by [`BrokeredRoot`].
pub const DEFAULT_MAX_LIST_ENTRIES: usize = 1024;

/// Default per-call write byte cap enforced by write-enabled [`BrokeredRoot`] handles (4 MiB).
pub const DEFAULT_MAX_WRITE_BYTES: usize = 4 * 1024 * 1024;

/// An authorized confined root directory registered with [`ConfinedFsCapBroker`].
///
/// Holds an open [`ConfinedRoot`] plus broker-side byte/entry caps. Newly opened roots are
/// strictly read-only (`allow_write == false`) unless explicitly opted in via
/// [`BrokeredRoot::with_write_enabled`].
#[derive(Debug)]
pub struct BrokeredRoot {
    pub handle: ResourceHandleId,
    pub confined_root: ConfinedRoot,
    pub max_read_bytes: usize,
    pub max_list_entries: usize,
    pub allow_write: bool,
    pub max_write_bytes: usize,
}

impl BrokeredRoot {
    /// Open `root_dir` as a read-only [`ConfinedRoot`] and bind it to `handle` with explicit
    /// read/list caps.
    pub fn open(
        handle: ResourceHandleId,
        root_dir: &Path,
        max_read_bytes: usize,
        max_list_entries: usize,
    ) -> Result<Self, SdkError> {
        let confined_root = ConfinedRoot::open(root_dir).map_err(map_fs_safe_error)?;
        Ok(Self {
            handle,
            confined_root,
            max_read_bytes,
            max_list_entries,
            allow_write: false,
            max_write_bytes: 0,
        })
    }

    /// Open `root_dir` as a read-only [`ConfinedRoot`] using default read/list caps.
    pub fn open_default(handle: ResourceHandleId, root_dir: &Path) -> Result<Self, SdkError> {
        Self::open(
            handle,
            root_dir,
            DEFAULT_MAX_READ_BYTES,
            DEFAULT_MAX_LIST_ENTRIES,
        )
    }

    /// Explicitly opt this [`BrokeredRoot`] into confined write/remove/rename operations bounded
    /// by `max_write_bytes`.
    pub fn with_write_enabled(mut self, max_write_bytes: usize) -> Self {
        self.allow_write = max_write_bytes > 0;
        self.max_write_bytes = max_write_bytes;
        self
    }

    fn check_writable(&self) -> Result<(), SdkError> {
        if self.allow_write {
            Ok(())
        } else {
            Err(SdkError::CapabilityDenied(format!(
                "filesystem root handle '{}' is read-only",
                self.handle
            )))
        }
    }

    fn read(
        &self,
        path: &str,
        offset: u64,
        max_bytes: usize,
    ) -> Result<HostFsReadResponse, SdkError> {
        if offset == 0 {
            let bounded = self
                .confined_root
                .read_file_bounded(path, max_bytes)
                .map_err(map_fs_safe_error)?;
            return Ok(HostFsReadResponse {
                content: bounded.bytes,
                eof: !bounded.truncated,
                total_size: bounded.total_size_bytes,
            });
        }

        let mut file = self
            .confined_root
            .open_file_readonly(path)
            .map_err(map_fs_safe_error)?;
        let total_size = file
            .metadata()
            .map_err(|err| {
                SdkError::Internal(format!(
                    "failed to stat opened confined file '{path}': {err}"
                ))
            })?
            .len();
        if offset >= total_size {
            return Ok(HostFsReadResponse {
                content: Vec::new(),
                eof: true,
                total_size,
            });
        }
        file.seek(SeekFrom::Start(offset)).map_err(|err| {
            SdkError::Internal(format!(
                "failed to seek confined file '{path}' to offset {offset}: {err}"
            ))
        })?;
        // One byte more than wanted shows whether the file goes on.
        let mut content = Vec::new();
        file.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut content)
            .map_err(|err| {
                SdkError::Internal(format!("failed reading confined file '{path}': {err}"))
            })?;
        let truncated = content.len() > max_bytes;
        content.truncate(max_bytes);
        Ok(HostFsReadResponse {
            content,
            eof: !truncated,
            total_size,
        })
    }
}

/// Dispatch-time revalidating multi-root filesystem capability broker implementing
/// [`HostCapProxy`].
#[derive(Debug, Clone)]
pub struct ConfinedFsCapBroker {
    epochs: LiveEpochFence,
    roots: Arc<RwLock<HashMap<ResourceHandleId, Arc<BrokeredRoot>>>>,
}

impl ConfinedFsCapBroker {
    /// Create a new [`ConfinedFsCapBroker`] enforcing `epochs` prior to every filesystem operation.
    pub fn new(epochs: LiveEpochFence) -> Self {
        Self {
            epochs,
            roots: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Register (or replace) a [`BrokeredRoot`] under its opaque [`ResourceHandleId`].
    pub fn register_root(&self, root: BrokeredRoot) {
        self.roots
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(root.handle.clone(), Arc::new(root));
    }

    /// Validate `dir` against `policy` (`$HOME` protection, symlink rejection, protected data
    /// directory exclusion) and register it as the primary `"workspace"` root handle.
    pub fn register_workspace_root(
        &self,
        dir: &Path,
        policy: &RootRegistrationPolicy,
    ) -> Result<ResourceHandleId, SdkError> {
        let handle = ResourceHandleId::new(DEFAULT_WORKSPACE_HANDLE)?;
        let canonical = validate_root_directory(dir, policy)?;
        let mut root = BrokeredRoot::open(
            handle.clone(),
            &canonical,
            policy.max_read_bytes,
            policy.max_list_entries,
        )?;
        if policy.allow_write {
            root = root.with_write_enabled(policy.max_write_bytes);
        }
        self.register_root(root);
        Ok(handle)
    }

    /// Validate `dir` against `policy` (`$HOME` protection, canonical symlink validation, and
    /// `R13` default-deny read-only defaults) and register it under an explicit extra root
    /// `handle` alongside `"workspace"`.
    ///
    /// Rejects overwriting the reserved `"workspace"` handle, rejects duplicate handles, and
    /// enforces [`MAX_EXTRA_ROOTS`].
    pub fn register_extra_root(
        &self,
        handle: ResourceHandleId,
        dir: &Path,
        policy: &RootRegistrationPolicy,
    ) -> Result<(), SdkError> {
        if handle.as_str() == DEFAULT_WORKSPACE_HANDLE {
            return Err(SdkError::InvalidArgument(format!(
                "use register_workspace_root to bind reserved handle '{DEFAULT_WORKSPACE_HANDLE}'"
            )));
        }
        let canonical = validate_root_directory(dir, policy)?;
        let mut root = BrokeredRoot::open(
            handle.clone(),
            &canonical,
            policy.max_read_bytes,
            policy.max_list_entries,
        )?;
        if policy.allow_write {
            root = root.with_write_enabled(policy.max_write_bytes);
        }

        let mut guard = self.roots.write().unwrap_or_else(PoisonError::into_inner);
        if guard.contains_key(&handle) {
            return Err(SdkError::InvalidArgument(format!(
                "extra filesystem root handle '{handle}' is already registered"
            )));
        }
        let existing_extra_count = guard
            .keys()
            .filter(|existing| existing.as_str() != DEFAULT_WORKSPACE_HANDLE)
            .count();
        if existing_extra_count >= MAX_EXTRA_ROOTS {
            return Err(SdkError::CapabilityDenied(format!(
                "extra root limit ({MAX_EXTRA_ROOTS}) exceeded"
            )));
        }
        guard.insert(handle, Arc::new(root));
        Ok(())
    }

    /// Validate and atomically register repeatable `--add-dir <dir>` roots as named extra handles
    /// (`"extra-1"`, `"extra-2"`, ...) alongside `"workspace"`.
    ///
    /// Fails closed atomically: if ANY directory violates `$HOME` protection, symlink checks, or
    /// [`MAX_EXTRA_ROOTS`], zero directories from `dirs` are registered.
    pub fn register_extra_dirs(
        &self,
        dirs: &[PathBuf],
        policy: &RootRegistrationPolicy,
    ) -> Result<Vec<ResourceHandleId>, SdkError> {
        if dirs.is_empty() {
            return Ok(Vec::new());
        }

        // Fast-path capacity check before performing filesystem validation/open calls.
        {
            let guard = self.roots.read().unwrap_or_else(PoisonError::into_inner);
            let existing_extra_count = guard
                .keys()
                .filter(|existing| existing.as_str() != DEFAULT_WORKSPACE_HANDLE)
                .count();
            if existing_extra_count.saturating_add(dirs.len()) > MAX_EXTRA_ROOTS {
                return Err(SdkError::CapabilityDenied(format!(
                    "adding {} extra roots would exceed limit {MAX_EXTRA_ROOTS}",
                    dirs.len()
                )));
            }
        }

        // Pre-validate and open every directory before acquiring the write lock so failure is atomic.
        let mut opened: Vec<ConfinedRoot> = Vec::with_capacity(dirs.len());
        for dir in dirs {
            let canonical = validate_root_directory(dir, policy)?;
            let confined_root = ConfinedRoot::open(&canonical).map_err(map_fs_safe_error)?;
            opened.push(confined_root);
        }

        // Acquire the write lock once, validate total capacity, and allocate all non-colliding
        // handles BEFORE inserting any root so batch registration is strictly atomic under
        // concurrent callers.
        let mut guard = self.roots.write().unwrap_or_else(PoisonError::into_inner);
        let existing_extra_count = guard
            .keys()
            .filter(|existing| existing.as_str() != DEFAULT_WORKSPACE_HANDLE)
            .count();
        if existing_extra_count.saturating_add(opened.len()) > MAX_EXTRA_ROOTS {
            return Err(SdkError::CapabilityDenied(format!(
                "adding {} extra roots would exceed limit {MAX_EXTRA_ROOTS}",
                opened.len()
            )));
        }

        let mut next_index: usize = 1;
        let mut handles: Vec<ResourceHandleId> = Vec::with_capacity(opened.len());
        for _ in 0..opened.len() {
            let handle = loop {
                let candidate = ResourceHandleId::new(format!("extra-{next_index}"))?;
                next_index = next_index.saturating_add(1);
                if !guard.contains_key(&candidate) && !handles.contains(&candidate) {
                    break candidate;
                }
            };
            handles.push(handle);
        }

        let allow_write = policy.allow_write && policy.max_write_bytes > 0;
        let max_write_bytes = if allow_write {
            policy.max_write_bytes
        } else {
            0
        };
        for (handle, confined_root) in handles.iter().cloned().zip(opened) {
            let root = BrokeredRoot {
                handle: handle.clone(),
                confined_root,
                max_read_bytes: policy.max_read_bytes,
                max_list_entries: policy.max_list_entries,
                allow_write,
                max_write_bytes,
            };
            guard.insert(handle, Arc::new(root));
        }
        Ok(handles)
    }

    /// Revoke a previously registered [`ResourceHandleId`]. Returns `true` if the handle existed.
    pub fn revoke_root(&self, handle: &ResourceHandleId) -> bool {
        self.roots
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(handle)
            .is_some()
    }

    /// Check whether `handle` is currently registered.
    pub fn has_root(&self, handle: &ResourceHandleId) -> bool {
        self.lookup_root(handle).is_ok()
    }

    /// Return all registered root handles in deterministic sorted order.
    pub fn list_roots(&self) -> Vec<ResourceHandleId> {
        let mut handles: Vec<ResourceHandleId> = self
            .roots
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        handles.sort();
        handles
    }

    /// Report whether a registered root handle permits writes (`None` if unregistered).
    pub fn is_root_writable(&self, handle: &ResourceHandleId) -> Option<bool> {
        self.roots
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(handle)
            .map(|root| root.allow_write)
    }

    /// Borrow the shared [`LiveEpochFence`] enforced by this broker.
    pub fn epochs(&self) -> &LiveEpochFence {
        &self.epochs
    }

    fn lookup_root(&self, handle: &ResourceHandleId) -> Result<Arc<BrokeredRoot>, SdkError> {
        self.roots
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(handle)
            .cloned()
            .ok_or_else(|| {
                SdkError::CapabilityDenied(format!(
                    "unknown or revoked filesystem root handle '{handle}'"
                ))
            })
    }
}

pub(super) fn map_fs_safe_error(err: FsSafeError) -> SdkError {
    match err {
        FsSafeError::SymlinkBlocked { .. }
        | FsSafeError::PathEscape { .. }
        | FsSafeError::PathTraversal { .. }
        | FsSafeError::AbsolutePathNotAllowed { .. }
        | FsSafeError::ReservedMetadataPath { .. }
        | FsSafeError::PermissionDenied { .. } => SdkError::CapabilityDenied(err.to_string()),
        FsSafeError::NotFound { .. } => SdkError::NotFound(err.to_string()),
        FsSafeError::InvalidPath { .. }
        | FsSafeError::AlreadyExists { .. }
        | FsSafeError::NotARegularFile { .. }
        | FsSafeError::NotADirectory { .. } => SdkError::InvalidArgument(err.to_string()),
        other => SdkError::Internal(other.to_string()),
    }
}

/// Epochs that a request carries.
#[derive(Clone, Copy)]
struct RequestEpochs(LeaseEpoch, PolicyEpoch, CapabilityEpoch);

impl ConfinedFsCapBroker {
    /// Run `operation` on the root `handle` in the thread pool for blocking calls.
    ///
    /// The epochs and the root are checked there and not before, because a busy pool can start the
    /// operation much later, and a revocation in between must still stop it.
    async fn run<T: Send + 'static>(
        &self,
        name: &str,
        epochs: RequestEpochs,
        handle: ResourceHandleId,
        operation: impl FnOnce(&BrokeredRoot) -> Result<T, SdkError> + Send + 'static,
    ) -> Result<T, SdkError> {
        let broker = self.clone();
        tokio::task::spawn_blocking(move || {
            let RequestEpochs(lease, policy, capability) = epochs;
            broker.epochs.validate(lease, policy, capability)?;
            let root = broker.lookup_root(&handle)?;
            operation(&root)
        })
        .await
        .map_err(|err| SdkError::Internal(format!("{name} worker task failed: {err}")))?
    }
}

#[async_trait]
impl HostCapProxy for ConfinedFsCapBroker {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        let epochs = RequestEpochs(req.lease_epoch, req.policy_epoch, req.capability_epoch);
        self.run("fs_read", epochs, req.root_handle, move |root| {
            let max_bytes = (req.max_bytes as usize).min(root.max_read_bytes);
            root.read(req.relative_path.as_str(), req.offset, max_bytes)
        })
        .await
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        let epochs = RequestEpochs(req.lease_epoch, req.policy_epoch, req.capability_epoch);
        self.run("fs_list", epochs, req.root_handle, move |root| {
            let max_entries = (req.max_entries as usize).min(root.max_list_entries);
            let listing = root
                .confined_root
                .list_dir_page_bounded(req.relative_path.as_str(), max_entries)
                .map_err(map_fs_safe_error)?;
            let entries = listing
                .entries
                .into_iter()
                .map(|entry| HostFsDirEntry {
                    name: entry.name,
                    is_dir: entry.kind == EntryKind::Directory,
                    byte_size: entry.size_bytes.unwrap_or(0),
                })
                .collect();
            Ok(HostFsListResponse {
                entries,
                truncated: listing.truncated,
            })
        })
        .await
    }

    async fn fs_write(&self, req: HostFsWriteRequest) -> Result<HostFsWriteResponse, SdkError> {
        let epochs = RequestEpochs(req.lease_epoch, req.policy_epoch, req.capability_epoch);
        self.run("fs_write", epochs, req.root_handle, move |root| {
            root.check_writable()?;
            if req.relative_path.is_root() {
                return Err(SdkError::InvalidArgument(
                    "fs_write requires a non-empty relative file path".into(),
                ));
            }
            if req.content.len() > root.max_write_bytes {
                return Err(SdkError::CapabilityDenied(format!(
                    "fs_write payload ({} bytes) exceeds broker limit ({} bytes) for root '{}'",
                    req.content.len(),
                    root.max_write_bytes,
                    root.handle
                )));
            }
            root.confined_root
                .write_file_atomic(
                    req.relative_path.as_str(),
                    &req.content,
                    req.create_parents,
                    req.overwrite,
                )
                .map_err(map_fs_safe_error)?;
            Ok(HostFsWriteResponse {
                bytes_written: req.content.len() as u64,
            })
        })
        .await
    }

    async fn fs_remove(&self, req: HostFsRemoveRequest) -> Result<(), SdkError> {
        let epochs = RequestEpochs(req.lease_epoch, req.policy_epoch, req.capability_epoch);
        self.run("fs_remove", epochs, req.root_handle, move |root| {
            root.check_writable()?;
            if req.relative_path.is_root() {
                return Err(SdkError::InvalidArgument(
                    "fs_remove requires a non-empty relative file path".into(),
                ));
            }
            root.confined_root
                .remove_file(req.relative_path.as_str())
                .map_err(map_fs_safe_error)
        })
        .await
    }

    async fn fs_rename(&self, req: HostFsRenameRequest) -> Result<(), SdkError> {
        let epochs = RequestEpochs(req.lease_epoch, req.policy_epoch, req.capability_epoch);
        self.run("fs_rename", epochs, req.root_handle, move |root| {
            root.check_writable()?;
            if req.from_path.is_root() || req.to_path.is_root() {
                return Err(SdkError::InvalidArgument(
                    "fs_rename requires non-empty relative source and destination file paths"
                        .into(),
                ));
            }
            root.confined_root
                .rename_file(
                    req.from_path.as_str(),
                    req.to_path.as_str(),
                    req.create_parents,
                    req.overwrite,
                )
                .map_err(map_fs_safe_error)
        })
        .await
    }

    async fn fs_stat(&self, req: HostFsStatRequest) -> Result<HostFsStatResponse, SdkError> {
        let epochs = RequestEpochs(req.lease_epoch, req.policy_epoch, req.capability_epoch);
        let handle = req.root_handle.clone();
        self.run("fs_stat", epochs, handle, move |root| {
            stat_under_root(root, &req)
        })
        .await
    }

    async fn fs_glob(&self, req: HostFsGlobRequest) -> Result<HostFsGlobResponse, SdkError> {
        let epochs = RequestEpochs(req.lease_epoch, req.policy_epoch, req.capability_epoch);
        let handle = req.root_handle.clone();
        self.run("fs_glob", epochs, handle, move |root| {
            glob_under_root(root, &req)
        })
        .await
    }

    async fn fs_grep(&self, req: HostFsGrepRequest) -> Result<HostFsGrepResponse, SdkError> {
        let epochs = RequestEpochs(req.lease_epoch, req.policy_epoch, req.capability_epoch);
        let handle = req.root_handle.clone();
        self.run("fs_grep", epochs, handle, move |root| {
            grep_under_root(root, &req)
        })
        .await
    }
}
