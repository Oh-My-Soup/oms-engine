//! [`StoreManager`], its settings and the paths below its data root.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use oms_contracts::{ArtifactDigest, ContentDigest, ExecutionContextScope};
use oms_platform_fs_safe::ExtractLimits;
use oms_platform_user::TEMP_FILE_PREFIX;

use super::{integrity::load_json_no_symlink, records::ActiveModulePointer};
use crate::{
    durable_files::remove_tree_best_effort,
    error::StoreError,
    grants::{HostGrantStore, execution_context_key},
    tuf::TufStateStore,
};

/// Default maximum compressed `.tar.gz` artifact size (256 MiB).
const DEFAULT_MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;

/// Default end-to-end timeout for the confined handshake smoke-test.
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Transactional confined module installer and local store manager (RFC-0001 §5.3).
#[derive(Debug, Clone)]
pub struct StoreManager {
    pub(super) data_root: PathBuf,
    pub(super) grant_store: HostGrantStore,
    pub(super) extract_limits: ExtractLimits,
    pub(super) max_archive_bytes: usize,
    pub(super) handshake_timeout: Duration,
}

impl StoreManager {
    /// Construct a new [`StoreManager`] storing generations, receipts, activation pointers,
    /// and resolution-only lockfiles beneath `data_root`, backed by `grant_store`.
    pub fn new(data_root: PathBuf, grant_store: HostGrantStore) -> Self {
        let extract_limits = ExtractLimits {
            max_entries: 4096,
            max_file_bytes: 128 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_path_depth: 32,
            max_path_bytes: 1024,
            allow_executable_files: true,
            extra_reserved_names: Vec::new(),
        };
        Self {
            data_root,
            grant_store,
            extract_limits,
            max_archive_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    /// Override archive extraction limits enforced by `oms-platform-fs-safe`.
    pub fn with_extract_limits(mut self, limits: ExtractLimits) -> Self {
        self.extract_limits = limits;
        self
    }

    /// Override the maximum `.tar.gz` compressed artifact byte size.
    pub fn with_max_archive_bytes(mut self, max_archive_bytes: usize) -> Self {
        self.max_archive_bytes = max_archive_bytes;
        self
    }

    /// Override the timeout for the confined zero-capability handshake smoke-test.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Root data directory managed by this [`StoreManager`].
    pub fn data_root(&self) -> &Path {
        &self.data_root
    }

    /// Reference to the backing context-bound [`HostGrantStore`].
    pub fn grant_store(&self) -> &HostGrantStore {
        &self.grant_store
    }

    /// Directory holding immutable content-addressed generations (`generations/`).
    pub fn generations_dir(&self) -> PathBuf {
        self.data_root.join("generations")
    }

    /// Path to a specific content-addressed generation directory (`generations/<digest>/`).
    pub fn generation_dir(&self, digest: &ArtifactDigest) -> PathBuf {
        self.generations_dir().join(digest.as_hex())
    }

    /// Directory holding host-owned generation integrity receipts (`manifests/`).
    pub fn manifests_dir(&self) -> PathBuf {
        self.data_root.join("manifests")
    }

    /// Path to the host-owned integrity receipt for `digest`.
    pub fn receipt_path(&self, digest: &ArtifactDigest) -> PathBuf {
        self.manifests_dir()
            .join(format!("{}.json", digest.as_hex()))
    }

    /// Directory holding temporary staging extractions (`staging/`).
    pub fn staging_dir(&self) -> PathBuf {
        self.data_root.join("staging")
    }

    /// Directory holding atomic activation pointers for `context`.
    pub fn active_dir_for_context(&self, context: &ExecutionContextScope) -> PathBuf {
        self.data_root
            .join("active")
            .join(context_dir_slug(context))
    }

    /// Path to the atomic activation pointer file for `(module_id, context)`.
    pub fn active_pointer_path(&self, module_id: &str, context: &ExecutionContextScope) -> PathBuf {
        self.active_dir_for_context(context)
            .join(format!("{}.json", safe_module_key(module_id)))
    }

    /// Path to the resolution-only `oms.lock` file maintained for `context`.
    pub fn lockfile_path_for_context(&self, context: &ExecutionContextScope) -> PathBuf {
        self.data_root
            .join("locks")
            .join(context_dir_slug(context))
            .join("oms.lock")
    }

    /// Resolve the executable entrypoint path inside the immutable generation referenced by `pointer`.
    pub fn entrypoint_path(&self, pointer: &ActiveModulePointer) -> PathBuf {
        self.generation_dir(&pointer.identity.artifact_digest)
            .join(pointer.entrypoint_rel_path.as_str())
    }

    /// Load the active module pointer for `(module_id, context)` if installed and activated.
    pub fn active_module(
        &self,
        module_id: &str,
        context: &ExecutionContextScope,
    ) -> Result<ActiveModulePointer, StoreError> {
        let pointer_path = self.active_pointer_path(module_id, context);
        if !pointer_path.exists() {
            return Err(StoreError::ModuleNotInstalled {
                module_id: module_id.to_owned(),
                context: execution_context_key(context),
            });
        }
        load_json_no_symlink(&pointer_path)
    }

    /// Directory holding the pointer of an activation that is being written (`pending/`).
    pub(super) fn pending_pointer_path(
        &self,
        module_id: &str,
        context: &ExecutionContextScope,
    ) -> PathBuf {
        self.data_root
            .join("pending")
            .join(context_dir_slug(context))
            .join(format!("{}.json", safe_module_key(module_id)))
    }

    /// Crash-recovery garbage collection for abandoned staging directories under `staging/`,
    /// and for temporary files of interrupted writes. Every install runs it first.
    ///
    /// Returns the number of staging directories removed. Does nothing while another install is
    /// running.
    pub fn gc_staging(&self) -> Result<usize, StoreError> {
        if !self.staging_dir().exists() {
            return Ok(0);
        }
        let Some(_staging_lock) = self.try_lock_staging()? else {
            return Ok(0);
        };
        let mut removed = 0usize;
        for path in dir_entries(&self.staging_dir())? {
            remove_tree_best_effort(&path)?;
            removed += 1;
        }
        remove_temp_files(&self.manifests_dir())?;

        let _activation_lock = self.lock_activation()?;
        for parent in ["active", "locks", "pending"] {
            for context_dir in dir_entries(&self.data_root.join(parent))? {
                remove_temp_files(&context_dir)?;
            }
        }
        Ok(removed)
    }

    /// Path to the default SQLite WAL TUF state store (`tuf_state.sqlite`) under `data_root`.
    pub fn tuf_state_path(&self) -> PathBuf {
        self.data_root.join("tuf_state.sqlite")
    }

    /// Open or initialize the default [`TufStateStore`] at `<data_root>/tuf_state.sqlite`.
    pub fn open_tuf_state_store(&self) -> Result<TufStateStore, StoreError> {
        TufStateStore::open(self.tuf_state_path())
    }

    /// Remove `data_root` cleanly even when immutable read-only generations (`0o500` / `0o400`)
    /// have been published inside it. Useful for clean teardown in tests and uninstall workflows.
    pub fn remove_all_managed_data(&self) -> Result<(), StoreError> {
        remove_tree_best_effort(&self.data_root)
    }
}

/// Paths inside `dir`, or nothing if it does not exist.
fn dir_entries(dir: &Path) -> Result<Vec<PathBuf>, StoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    fs::read_dir(dir)
        .and_then(|entries| entries.map(|entry| Ok(entry?.path())).collect())
        .map_err(|error| StoreError::io(format!("read_dir '{}'", dir.display()), error))
}

/// Remove what an interrupted atomic write left in `dir`.
fn remove_temp_files(dir: &Path) -> Result<(), StoreError> {
    for path in dir_entries(dir)? {
        let is_temp_file = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(TEMP_FILE_PREFIX));
        if is_temp_file {
            fs::remove_file(&path)
                .map_err(|error| StoreError::io(format!("remove '{}'", path.display()), error))?;
        }
    }
    Ok(())
}

fn context_dir_slug(context: &ExecutionContextScope) -> String {
    let key = execution_context_key(context);
    let digest = ContentDigest::sha256_of(key.as_bytes());
    format!("ctx-{:.24}", digest.as_hex())
}

fn safe_module_key(module_id: &str) -> String {
    let digest = ContentDigest::sha256_of(module_id.as_bytes());
    let slug: String = module_id
        .chars()
        .take(32)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    format!("{slug}-{:.16}", digest.as_hex())
}
