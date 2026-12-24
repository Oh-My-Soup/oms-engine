//! The host grant that a loaded module runs under, checked again before every use
//! (RFC-0001 §4.3, §5.2).

use std::{future::pending, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{CapabilitySpec, ExecutionContextScope, ModuleIdentity, ResourceHandleId};
use oms_sdk::{
    HostCapProxy, HostFsListRequest, HostFsListResponse, HostFsReadRequest, HostFsReadResponse,
    SdkError,
};
use oms_security_runtime::LiveEpochFence;
use oms_store::{
    GrantCheck, HostGrantRecord, HostGrantStore, StoreError, limit_to_grant, with_workspace_handle,
};
use tokio::sync::watch;

/// The row of the grant store that a grant came from.
struct StoredGrant {
    store: HostGrantStore,
    identity: ModuleIdentity,
    context: ExecutionContextScope,
    /// The capabilities as the user approved them, with the root names of the signed manifest.
    capabilities: Vec<CapabilitySpec>,
    /// The name under which the host registered the workspace root.
    host_workspace: ResourceHandleId,
}

/// What the host allows a confined module. This is the `module` authority layer of its calls.
///
/// Once the grant is revoked, has expired or was narrowed, it stays revoked here: the module is
/// stopped and must be loaded again.
pub struct ModuleGrant {
    capabilities: Vec<CapabilitySpec>,
    stored: Option<StoredGrant>,
    revocation: watch::Sender<Option<String>>,
}

impl std::fmt::Debug for ModuleGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModuleGrant")
            .field("capabilities", &self.capabilities)
            .field("revocation", &self.revocation())
            .finish_non_exhaustive()
    }
}

impl ModuleGrant {
    /// No host capability at all, for a module that was started without a verified grant.
    pub(super) fn nothing() -> Self {
        Self {
            capabilities: Vec::new(),
            stored: None,
            revocation: watch::Sender::new(None),
        }
    }

    /// The verified `record` of `store`, with the workspace root named as the host names it.
    pub(super) fn from_record(
        store: HostGrantStore,
        record: HostGrantRecord,
        host_workspace: ResourceHandleId,
    ) -> Self {
        Self {
            capabilities: with_workspace_handle(&record.capabilities, &host_workspace),
            stored: Some(StoredGrant {
                store,
                identity: record.identity,
                context: record.execution_context_scope,
                capabilities: record.capabilities,
                host_workspace,
            }),
            revocation: watch::Sender::new(None),
        }
    }

    /// The granted capabilities.
    pub fn capabilities(&self) -> &[CapabilitySpec] {
        &self.capabilities
    }

    /// Why the grant ended, or `None` while it is valid as far as this process knows.
    pub fn revocation(&self) -> Option<String> {
        self.revocation.borrow().clone()
    }

    /// Whether this grant came from the grant store.
    pub(super) fn is_verified(&self) -> bool {
        self.stored.is_some()
    }

    /// Whether `self` and `other` represent the exact same grant verification status, grant store,
    /// module identity, execution context, host workspace handle, and granted capabilities.
    pub(super) fn same_scope(&self, other: &Self) -> bool {
        if self.capabilities != other.capabilities {
            return false;
        }
        match (&self.stored, &other.stored) {
            (None, None) => true,
            (Some(left), Some(right)) => {
                left.store.db_path() == right.store.db_path()
                    && left.identity == right.identity
                    && left.context == right.context
                    && left.capabilities == right.capabilities
                    && left.host_workspace == right.host_workspace
            }
            (Some(_), None) | (None, Some(_)) => false,
        }
    }

    /// `requested` with its unstated limits filled in from this grant, or `None` if the grant does
    /// not cover it.
    pub(crate) fn limit(&self, requested: &CapabilitySpec) -> Option<CapabilitySpec> {
        limit_to_grant(requested, &self.capabilities)
    }

    /// `requested` as this grant limits it, without the capabilities that it does not cover and
    /// with the workspace root named as the host names it.
    pub(super) fn limit_all(&self, requested: &[CapabilitySpec]) -> Vec<CapabilitySpec> {
        let limited: Vec<CapabilitySpec> = requested
            .iter()
            .filter_map(|capability| self.limit(capability))
            .collect();
        match &self.stored {
            Some(stored) => with_workspace_handle(&limited, &stored.host_workspace),
            None => limited,
        }
    }

    /// Check the grant against the grant store again.
    ///
    /// # Errors
    ///
    /// Fails if the grant ended, which also stops the module, or if the store cannot be read.
    pub(crate) fn revalidate(&self) -> Result<(), SdkError> {
        if let Some(reason) = self.revocation() {
            return Err(SdkError::CapabilityDenied(reason));
        }
        let Some(stored) = &self.stored else {
            return Ok(());
        };
        let policy_epoch = stored
            .store
            .current_policy_epoch()
            .map_err(|error| unreadable_grant_store(&error))?;
        let check = stored
            .store
            .is_authorized(
                &stored.identity,
                &stored.context,
                &stored.capabilities,
                policy_epoch,
            )
            .map_err(|error| unreadable_grant_store(&error))?;
        let cause = match check {
            GrantCheck::Authorized { .. } => return Ok(()),
            GrantCheck::Denied { reason, .. } => reason,
            GrantCheck::CrossContextGrantDenied { .. } => {
                "no grant is left for this context".to_owned()
            }
        };
        let reason = format!(
            "the grant of module `{}` ended: {cause}",
            stored.identity.module_id
        );
        self.revocation.send_replace(Some(reason.clone()));
        Err(SdkError::CapabilityDenied(reason))
    }

    /// Wait until [`Self::revalidate`] finds that the grant ended.
    pub(super) async fn revoked(&self) {
        let mut revocation = self.revocation.subscribe();
        // The sender lives in `self`, so the channel cannot close during this borrow.
        if revocation.wait_for(Option::is_some).await.is_err() {
            pending::<()>().await;
        }
    }
}

/// Advance `epochs` to the policy and capability epochs of `grants`, which another process may
/// have changed.
pub(super) fn refresh_epochs(
    grants: &HostGrantStore,
    epochs: &LiveEpochFence,
) -> Result<(), SdkError> {
    let policy_epoch = grants
        .current_policy_epoch()
        .map_err(|error| unreadable_grant_store(&error))?;
    let capability_epoch = grants
        .current_capability_epoch()
        .map_err(|error| unreadable_grant_store(&error))?;
    epochs.advance_policy(policy_epoch);
    epochs.advance_capability(capability_epoch);
    Ok(())
}

fn unreadable_grant_store(error: &StoreError) -> SdkError {
    SdkError::CapabilityDenied(format!("the grant store could not be read: {error}"))
}

/// Host capabilities of a module with a verified grant. Every callback of the module checks the
/// grant and the epochs again before the broker does any I/O.
pub(crate) struct GrantedHostCaps {
    broker: Arc<dyn HostCapProxy>,
    epochs: LiveEpochFence,
    grant: Arc<ModuleGrant>,
}

impl GrantedHostCaps {
    /// `epochs` must be the fence that `broker` checks requests against.
    pub(crate) fn new(
        broker: Arc<dyn HostCapProxy>,
        epochs: LiveEpochFence,
        grant: Arc<ModuleGrant>,
    ) -> Self {
        Self {
            broker,
            epochs,
            grant,
        }
    }

    fn revalidate(&self) -> Result<(), SdkError> {
        self.grant.revalidate()?;
        match &self.grant.stored {
            Some(stored) => refresh_epochs(&stored.store, &self.epochs),
            None => Ok(()),
        }
    }
}

#[async_trait]
impl HostCapProxy for GrantedHostCaps {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        self.revalidate()?;
        self.broker.fs_read(req).await
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        self.revalidate()?;
        self.broker.fs_list(req).await
    }
}
