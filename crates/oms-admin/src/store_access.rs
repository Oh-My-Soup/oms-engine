//! Opens the host stores that the store commands share, with their location checks.

use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use oms_contracts::{PolicyEpoch, StoreTrustRootId};
use oms_store::HostGrantStore;

use crate::AdminResult;

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Parse the trust root ID that the command line option `flag` gives.
pub(crate) fn parse_trust_root_id(flag: &str, raw: &str) -> AdminResult<StoreTrustRootId> {
    StoreTrustRootId::new(raw.trim()).map_err(|error| format!("invalid {flag}: {error}"))
}

/// Open the grant store in `data_dir`, which must be outside `project_path`.
pub(crate) fn open_grant_store(
    data_dir: &Path,
    project_path: Option<&Path>,
) -> AdminResult<HostGrantStore> {
    let grant_store = HostGrantStore::open(data_dir.join("grants.sqlite"))
        .map_err(|error| format!("failed to open HostGrantStore: {error}"))?;
    if let Some(project) = project_path {
        grant_store
            .assert_outside_project(project)
            .map_err(|error| format!("unsafe grant store location: {error}"))?;
    }
    Ok(grant_store)
}

pub(crate) fn current_policy_epoch(grant_store: &HostGrantStore) -> AdminResult<PolicyEpoch> {
    grant_store
        .current_policy_epoch()
        .map_err(|error| format!("failed to read current policy_epoch: {error}"))
}
