//! [`StoreManager`], its settings and the paths below its data root.

use std::{
    fs,
    path::{Path, PathBuf},
};

use oms_contracts::{ArtifactDigest, ContentDigest, ExecutionContextScope, ModuleIdentity};
use oms_platform_user::TEMP_FILE_PREFIX;

use super::{integrity::load_json_no_symlink, records::ActiveModulePointer};
use crate::{
    durable_files::remove_tree_best_effort,
    error::StoreError,
    grants::{HostGrantStore, execution_context_key},
    marketplace::QUARANTINE_BUNDLE_ENTRYPOINT,
    tuf::TufStateStore,
};

/// Transactional confined module installer and local store manager (RFC-0001 §5.3).
#[derive(Debug, Clone)]
pub struct StoreManager {
    pub(super) data_root: PathBuf,
    pub(super) grant_store: HostGrantStore,
}

impl StoreManager {
    /// Construct a new [`StoreManager`] storing generations, receipts, activation pointers,
    /// and resolution-only lockfiles beneath `data_root`, backed by `grant_store`.
    pub fn new(data_root: PathBuf, grant_store: HostGrantStore) -> Self {
        Self {
            data_root,
            grant_store,
        }
    }

    /// Reference to the backing context-bound [`HostGrantStore`].
    pub fn grant_store(&self) -> &HostGrantStore {
        &self.grant_store
    }

    /// Directory holding immutable content-addressed generations (`generations/`).
    pub(super) fn generations_dir(&self) -> PathBuf {
        self.data_root.join("generations")
    }

    /// Path to a specific content-addressed generation directory (`generations/<digest>/`).
    pub fn generation_dir(&self, digest: &ArtifactDigest) -> PathBuf {
        self.generations_dir().join(digest.as_hex())
    }

    /// Directory holding host-owned generation integrity receipts (`manifests/`).
    pub(super) fn manifests_dir(&self) -> PathBuf {
        self.data_root.join("manifests")
    }

    /// Path to the host-owned integrity receipt for `digest`. If the archive was installed from
    /// several stores, this is the receipt of the first one.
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
    pub(super) fn entrypoint_path(&self, pointer: &ActiveModulePointer) -> PathBuf {
        self.generation_dir(&pointer.identity.artifact_digest)
            .join(pointer.entrypoint_rel_path.as_str())
    }

    /// Returns `true` if the installed receipt for `identity` marks it as a declarative
    /// quarantined legacy marketplace bundle rather than an executable module.
    pub fn is_quarantined_bundle(&self, identity: &ModuleIdentity) -> Result<bool, StoreError> {
        let receipt = self.load_receipt(identity)?;
        Ok(receipt.is_quarantined_bundle
            || receipt.target.entrypoint_rel_path.as_str() == QUARANTINE_BUNDLE_ENTRYPOINT)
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
        let leftovers = dir_entries(&self.staging_dir())?;
        for path in &leftovers {
            remove_tree_best_effort(path)?;
        }
        remove_temp_files(&self.manifests_dir())?;

        let _activation_lock = self.lock_activation()?;
        for parent in ["active", "locks", "pending"] {
            for context_dir in dir_entries(&self.data_root.join(parent))? {
                remove_temp_files(&context_dir)?;
            }
        }
        Ok(leftovers.len())
    }

    /// Open or initialize the default [`TufStateStore`] at `<data_root>/tuf_state.sqlite`.
    pub fn open_tuf_state_store(&self) -> Result<TufStateStore, StoreError> {
        TufStateStore::open(self.data_root.join("tuf_state.sqlite"))
    }

    /// Remove `data_root` cleanly even when immutable read-only generations (`0o500` / `0o400`)
    /// have been published inside it. Useful for clean teardown in tests and uninstall workflows.
    pub fn remove_all_managed_data(&self) -> Result<(), StoreError> {
        remove_tree_best_effort(&self.data_root)
    }
}

/// Paths inside `dir`, or nothing if it does not exist.
pub(super) fn dir_entries(dir: &Path) -> Result<Vec<PathBuf>, StoreError> {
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
