//! Installs modules from local stores for the tests of the installer.
//!
//! The module is an imported plugin. Its install starts no process and compiles no component, so
//! these tests run on every system.

use std::{fs, path::PathBuf};

use oms_contracts::{ExecutionContextScope, ModuleIdentity, PolicyEpoch, StoreTrustRootId};
use tempfile::TempDir;

use super::{InstalledModule, StoreManager};
use crate::{
    grants::HostGrantStore,
    marketplace::{import_legacy_marketplace_plugin, package_quarantined_plugin_to_store},
    trust::{SignedTargetEntry, StoreKeypair, TrustedStoreRoot},
};

pub(super) struct TestInstalls {
    pub(super) manager: StoreManager,
    /// Dropped last: Windows does not delete a database that is still open.
    root: TempDir,
}

impl TestInstalls {
    pub(super) const MODULE_ID: &str = "notes";

    pub(super) fn new() -> Self {
        let root = TempDir::new().unwrap();
        let data_root = root.path().join("data");
        let grant_store = HostGrantStore::open(data_root.join("grants.sqlite")).unwrap();
        Self {
            manager: StoreManager::new(data_root, grant_store),
            root,
        }
    }

    /// Grant what `identity` requests, which is nothing.
    pub(super) fn grant(&self, identity: &ModuleIdentity, context: &ExecutionContextScope) {
        self.manager
            .grant_store
            .grant(identity, context, Vec::new(), PolicyEpoch::initial(), None)
            .unwrap();
    }

    /// Publish `version` in the store `store_name`, grant it and install it for the user.
    pub(super) async fn install(&self, store_name: &str, version: &str) -> InstalledModule {
        let (store, target) = self.publish(store_name, version);
        self.grant(
            &target.module_identity(),
            &ExecutionContextScope::UserGlobal,
        );
        self.install_from(&store, version).await
    }

    /// Like [`Self::install`], but without a grant and thus without activation.
    pub(super) async fn stage(&self, store_name: &str, version: &str) -> InstalledModule {
        let (store, _) = self.publish(store_name, version);
        self.install_from(&store, version).await
    }

    /// Grant a staged module and activate it for the user.
    pub(super) fn activate(&self, staged: &InstalledModule) {
        let context = ExecutionContextScope::UserGlobal;
        self.grant(&staged.identity, &context);
        self.manager
            .activate_installed(
                &staged.identity.artifact_digest,
                &context,
                PolicyEpoch::initial(),
            )
            .unwrap();
    }

    fn publish(&self, store_name: &str, version: &str) -> (TrustedStoreRoot, SignedTargetEntry) {
        let plugin_dir: PathBuf = self.root.path().join(format!("plugin-{version}"));
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("oms-plugin.json"),
            format!(
                r#"{{"name": "{}", "version": "{version}"}}"#,
                Self::MODULE_ID
            ),
        )
        .unwrap();
        // Every version gets a store of its own, so that a new key is no problem.
        package_quarantined_plugin_to_store(
            &import_legacy_marketplace_plugin(&plugin_dir).unwrap(),
            &self
                .root
                .path()
                .join(format!("store-{store_name}-{version}")),
            StoreTrustRootId::new(store_name).unwrap(),
            &StoreKeypair::generate(),
            1_760_000_000,
        )
        .unwrap()
    }

    async fn install_from(&self, store: &TrustedStoreRoot, version: &str) -> InstalledModule {
        self.manager
            .install_from_local_store(
                store,
                Self::MODULE_ID,
                Some(version),
                &ExecutionContextScope::UserGlobal,
                PolicyEpoch::initial(),
                true,
            )
            .await
            .unwrap()
    }
}

impl Drop for TestInstalls {
    fn drop(&mut self) {
        // The published generations are read-only, which the temporary directory cannot remove.
        self.manager.remove_all_managed_data().unwrap_or_default();
    }
}
