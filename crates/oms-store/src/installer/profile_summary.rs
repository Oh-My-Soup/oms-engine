//! Summary of the modules that are active in a context.

use std::{fs, path::PathBuf};

use oms_contracts::ExecutionContextScope;

use super::{
    integrity::load_json_no_symlink,
    layout::StoreManager,
    records::{ActiveModulePointer, ProfileModuleEntry, ProfileSummary},
};
use crate::{error::StoreError, grants::execution_context_key};

impl StoreManager {
    /// Inspect all active modules and local host grants scoped strictly to `context`
    /// (`oms profile show`).
    pub fn show_profile(
        &self,
        context: &ExecutionContextScope,
    ) -> Result<ProfileSummary, StoreError> {
        let policy_epoch = self.grant_store.current_policy_epoch()?;
        let capability_epoch = self.grant_store.current_capability_epoch()?;
        let context_grants = self.grant_store.list_grants_for_context(context)?;
        let active_dir = self.active_dir_for_context(context);

        let mut active_modules = Vec::new();
        if active_dir.exists() {
            let mut entries: Vec<PathBuf> = fs::read_dir(&active_dir)
                .map_err(|error| {
                    StoreError::io(format!("read_dir '{}'", active_dir.display()), error)
                })?
                .filter_map(|res| res.ok().map(|entry| entry.path()))
                .filter(|path| {
                    path.extension().is_some_and(|ext| ext == "json")
                        && path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| !n.starts_with(".tmp-"))
                })
                .collect();
            entries.sort();

            for path in entries {
                let ptr: ActiveModulePointer = load_json_no_symlink(&path)?;
                let effective_epoch = ptr.policy_epoch.max(policy_epoch);
                let grant_check = self.grant_store.is_authorized(
                    &ptr.identity,
                    context,
                    &ptr.requested_capabilities,
                    effective_epoch,
                )?;
                let generation_dir = self.generation_dir(&ptr.identity.artifact_digest);
                let entrypoint_path = self.entrypoint_path(&ptr);
                active_modules.push(ProfileModuleEntry {
                    identity: ptr.identity,
                    trust_class: ptr.trust_class,
                    generation_dir,
                    entrypoint_path,
                    requested_capabilities: ptr.requested_capabilities,
                    discovered_tools: ptr.discovered_tools,
                    grant_check,
                });
            }
        }

        active_modules
            .sort_by(|left, right| left.identity.module_id.cmp(&right.identity.module_id));

        Ok(ProfileSummary {
            context: context.clone(),
            context_key: execution_context_key(context),
            data_root: self.data_root.clone(),
            lockfile_path: self.lockfile_path_for_context(context),
            policy_epoch,
            capability_epoch,
            active_modules,
            context_grants,
        })
    }
}
