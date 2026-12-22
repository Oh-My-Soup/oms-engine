//! Dispatch-time revalidating filesystem capability broker
//! (RFC-0001 §4.3, R13, B3, Scenarios 7 & 10).
//!
//! Every [`HostCapProxy::fs_read`] and [`HostCapProxy::fs_list`] call:
//! 1. Revalidates `(lease_epoch, policy_epoch, capability_epoch)` against [`LiveEpochFence`]
//!    **before** touching the filesystem (`SdkError::StaleEpoch` on mismatch).
//! 2. Resolves the opaque [`ResourceHandleId`] against the broker's registered open
//!    [`ConfinedRoot`] handles (`SdkError::CapabilityDenied` on unknown or revoked handles).
//! 3. Delegates directly to [`ConfinedRoot`] (`openat2` `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//!    RESOLVE_NO_MAGICLINKS`), clamping `max_bytes` and `max_entries` to broker limits.

use std::{
    collections::HashMap,
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::{Arc, RwLock},
};

use async_trait::async_trait;
use oms_contracts::ResourceHandleId;
use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError};
use oms_sdk::{
    HostCapProxy, HostFsDirEntry, HostFsListRequest, HostFsListResponse, HostFsReadRequest,
    HostFsReadResponse, SdkError,
};

use crate::epochs::LiveEpochFence;

/// Default per-call read byte cap enforced by [`BrokeredRoot`].
pub const DEFAULT_MAX_READ_BYTES: usize = 1024 * 1024;

/// Default per-call directory listing entry cap enforced by [`BrokeredRoot`].
pub const DEFAULT_MAX_LIST_ENTRIES: usize = 1024;

/// An authorized confined root directory registered with [`ConfinedFsCapBroker`].
///
/// Holds an open [`ConfinedRoot`] `OwnedFd` directory handle plus broker-side byte/entry caps.
#[derive(Debug)]
pub struct BrokeredRoot {
    pub handle: ResourceHandleId,
    pub confined_root: ConfinedRoot,
    pub max_read_bytes: usize,
    pub max_list_entries: usize,
}

impl BrokeredRoot {
    /// Open `root_dir` as a [`ConfinedRoot`] and bind it to `handle` with explicit read/list caps.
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
        })
    }

    /// Open `root_dir` as a [`ConfinedRoot`] using default read/list caps.
    pub fn open_default(handle: ResourceHandleId, root_dir: &Path) -> Result<Self, SdkError> {
        Self::open(
            handle,
            root_dir,
            DEFAULT_MAX_READ_BYTES,
            DEFAULT_MAX_LIST_ENTRIES,
        )
    }
}

/// Dispatch-time revalidating filesystem capability broker implementing [`HostCapProxy`].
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
        let mut guard = self
            .roots
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(root.handle.clone(), Arc::new(root));
    }

    /// Revoke a previously registered [`ResourceHandleId`]. Returns `true` if the handle existed.
    pub fn revoke_root(&self, handle: &ResourceHandleId) -> bool {
        let mut guard = self
            .roots
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(handle).is_some()
    }

    /// Check whether `handle` is currently registered.
    pub fn has_root(&self, handle: &ResourceHandleId) -> bool {
        let guard = self
            .roots
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.contains_key(handle)
    }

    /// Borrow the shared [`LiveEpochFence`] enforced by this broker.
    pub fn epochs(&self) -> &LiveEpochFence {
        &self.epochs
    }

    fn lookup_root(&self, handle: &ResourceHandleId) -> Result<Arc<BrokeredRoot>, SdkError> {
        let guard = self
            .roots
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(handle).cloned().ok_or_else(|| {
            SdkError::CapabilityDenied(format!(
                "unknown or revoked filesystem root handle '{handle}'"
            ))
        })
    }
}

fn map_fs_safe_error(err: FsSafeError) -> SdkError {
    match err {
        FsSafeError::SymlinkBlocked { .. }
        | FsSafeError::PathEscape { .. }
        | FsSafeError::PathTraversal { .. }
        | FsSafeError::AbsolutePathNotAllowed { .. }
        | FsSafeError::ReservedMetadataPath { .. }
        | FsSafeError::PermissionDenied { .. } => SdkError::CapabilityDenied(err.to_string()),
        FsSafeError::NotFound { .. } => SdkError::NotFound(err.to_string()),
        FsSafeError::InvalidPath { .. }
        | FsSafeError::NotARegularFile { .. }
        | FsSafeError::NotADirectory { .. } => SdkError::InvalidArgument(err.to_string()),
        other => SdkError::Internal(other.to_string()),
    }
}

#[async_trait]
impl HostCapProxy for ConfinedFsCapBroker {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        // 1. Revalidate live epochs BEFORE touching any filesystem state (R13, B3, Scenario 10).
        self.epochs
            .validate(req.lease_epoch, req.policy_epoch, req.capability_epoch)?;

        // 2. Resolve opaque handle (fail closed on unknown/revoked handle).
        let root = self.lookup_root(&req.root_handle)?;

        // 3. Clamp requested byte budget to broker limit.
        let effective_max_bytes = (req.max_bytes as usize).min(root.max_read_bytes);
        let rel_path = req.relative_path.as_str().to_owned();
        let offset = req.offset;

        // 4. Execute confined read on blocking threadpool via openat2 ConfinedRoot.
        tokio::task::spawn_blocking(move || {
            if offset == 0 {
                let bounded = root
                    .confined_root
                    .read_file_bounded(&rel_path, effective_max_bytes)
                    .map_err(map_fs_safe_error)?;
                Ok(HostFsReadResponse {
                    content: bounded.bytes,
                    eof: !bounded.truncated,
                    total_size: bounded.total_size_bytes,
                })
            } else {
                let mut file = root
                    .confined_root
                    .open_file_readonly(&rel_path)
                    .map_err(map_fs_safe_error)?;
                let total_size = file
                    .metadata()
                    .map_err(|err| {
                        SdkError::Internal(format!(
                            "failed to stat opened confined file '{rel_path}': {err}"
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
                        "failed to seek confined file '{rel_path}' to offset {offset}: {err}"
                    ))
                })?;

                let read_cap = (effective_max_bytes as u64).saturating_add(1);
                let mut content = Vec::new();
                file.take(read_cap)
                    .read_to_end(&mut content)
                    .map_err(|err| {
                        SdkError::Internal(format!(
                            "failed reading confined file '{rel_path}': {err}"
                        ))
                    })?;

                let truncated = content.len() > effective_max_bytes;
                if truncated {
                    content.truncate(effective_max_bytes);
                }

                Ok(HostFsReadResponse {
                    content,
                    eof: !truncated,
                    total_size,
                })
            }
        })
        .await
        .map_err(|err| SdkError::Internal(format!("fs_read worker task failed: {err}")))?
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        // 1. Revalidate live epochs BEFORE touching any filesystem state (R13, B3, Scenario 10).
        self.epochs
            .validate(req.lease_epoch, req.policy_epoch, req.capability_epoch)?;

        // 2. Resolve opaque handle (fail closed on unknown/revoked handle).
        let root = self.lookup_root(&req.root_handle)?;

        // 3. Clamp requested entry budget to broker limit.
        let effective_max_entries = (req.max_entries as usize).min(root.max_list_entries);
        let rel_path = req.relative_path.as_str().to_owned();

        // 4. Execute confined directory listing on blocking threadpool via openat2 ConfinedRoot.
        tokio::task::spawn_blocking(move || {
            let listing = root
                .confined_root
                .list_dir_page_bounded(&rel_path, effective_max_entries)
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
        .map_err(|err| SdkError::Internal(format!("fs_list worker task failed: {err}")))?
    }
}
