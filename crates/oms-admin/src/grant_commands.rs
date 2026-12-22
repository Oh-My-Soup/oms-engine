//! `store grant` and `store revoke`: record and withdraw the capabilities of a module in a context.

use std::path::Path;

use oms_contracts::StoreTrustRootId;
use oms_store::{
    HostGrantStore, SignedTargetEntry, StoreConfig, StoreManager, TufRemoteClient,
    current_target_triple, execution_context_key,
};
use serde::Serialize;

use crate::{
    AdminResult,
    context_scope::parse_context_scope,
    json_output::{print_json, print_line},
    store_access::{current_policy_epoch, now_unix_secs, open_grant_store, parse_trust_root_id},
    tuf_commands::{TufRemoteOptions, open_tuf_state, tuf_remote_config},
};

/// Options of `store grant`. The module comes from a local store (`store_root` and `pubkey`) or
/// from a TUF repository (`repo_url` and `bootstrap_root`).
#[derive(Debug)]
pub struct GrantRequest<'a> {
    pub data_dir: &'a Path,
    pub store_root: Option<&'a str>,
    pub pubkey: Option<&'a str>,
    pub repo_url: Option<&'a str>,
    pub bootstrap_root: Option<&'a Path>,
    /// Use only the cached TUF metadata.
    pub offline: bool,
    pub trust_root: &'a str,
    pub module_id: &'a str,
    pub version: Option<&'a str>,
    /// Value of `--context`, for example `user` or `project:/path`.
    pub context: &'a str,
}

/// Options of `store revoke`.
#[derive(Debug)]
pub struct RevokeRequest<'a> {
    pub data_dir: &'a Path,
    pub module_id: &'a str,
    /// Value of `--context`, for example `user` or `project:/path`.
    pub context: &'a str,
}

#[derive(Debug, Serialize)]
struct GrantOutput<'a> {
    grant_id: &'a str,
    module_id: &'a str,
    version: String,
    target_triple: &'a str,
    artifact_digest: &'a str,
    trust_root_id: &'a str,
    context_key: String,
    policy_epoch: u64,
    capability_epoch: u64,
    granted_capabilities_count: usize,
}

#[derive(Debug, Serialize)]
struct RevokeOutput<'a> {
    module_id: &'a str,
    context_key: String,
    capability_epoch: u64,
    revoked_grants: Vec<RevokedGrant>,
}

#[derive(Debug, Serialize)]
struct RevokedGrant {
    grant_id: String,
    version: String,
    trust_root_id: String,
    artifact_digest: String,
}

/// Withdraw every grant of a module in one context and advance the capability epoch, so that a
/// running session refuses its next call to the module.
pub fn revoke(request: &RevokeRequest<'_>, json_output: bool) -> AdminResult<()> {
    let (context, project_path) = parse_context_scope(request.context)?;
    let grant_store = open_grant_store(request.data_dir, project_path.as_deref())?;
    let context_key = execution_context_key(&context);
    let revoked = grant_store
        .revoke_module(request.module_id, &context)
        .map_err(|error| format!("failed to revoke `{}`: {error}", request.module_id))?;
    if revoked.is_empty() {
        return Err(format!(
            "module `{}` has no active grant in context `{context_key}`",
            request.module_id
        ));
    }
    let capability_epoch = grant_store
        .current_capability_epoch()
        .map_err(|error| format!("failed to read current capability_epoch: {error}"))?;

    let out = RevokeOutput {
        module_id: request.module_id,
        context_key,
        capability_epoch: capability_epoch.as_u64(),
        revoked_grants: revoked
            .into_iter()
            .map(|grant| RevokedGrant {
                grant_id: grant.grant_id,
                version: grant.identity.version.to_string(),
                trust_root_id: grant.identity.store_trust_root_id.as_str().to_owned(),
                artifact_digest: grant.identity.artifact_digest.as_hex().to_owned(),
            })
            .collect(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!("Revoked host grants:"))?;
        print_line(format_args!("  module           : {}", out.module_id))?;
        print_line(format_args!("  context_key      : {}", out.context_key))?;
        print_line(format_args!(
            "  capability_epoch : {}",
            out.capability_epoch
        ))?;
        for grant in &out.revoked_grants {
            print_line(format_args!(
                "  grant_id         : {} ({})",
                grant.grant_id, grant.version
            ))?;
        }
    }
    Ok(())
}

/// Authenticate a store target and grant its requested capabilities in one context.
pub async fn grant(request: &GrantRequest<'_>, json_output: bool) -> AdminResult<()> {
    let trust_root_id = parse_trust_root_id("--trust-root", request.trust_root)?;
    let (context, project_path) = parse_context_scope(request.context)?;
    let grant_store = open_grant_store(request.data_dir, project_path.as_deref())?;

    let target = match (
        request.store_root,
        request.pubkey,
        request.repo_url,
        request.bootstrap_root,
    ) {
        (Some(store_root), Some(pubkey), None, None) => {
            resolve_local_target(request, trust_root_id, store_root, pubkey)?
        }
        (None, None, Some(repo_url), Some(bootstrap_root)) => {
            let remote = TufRemoteOptions {
                repo_url,
                bootstrap_root,
                offline: request.offline,
            };
            resolve_tuf_target(
                request,
                trust_root_id,
                &remote,
                &grant_store,
                project_path.as_deref(),
            )
            .await?
        }
        _ => {
            return Err(
                "specify either (--store-root <DIR> --pubkey <HEX>) for a local signed store or (--repo-url <URL> --bootstrap-root <ROOT_JSON>) for a TUF remote repository"
                    .to_owned(),
            );
        }
    };

    let policy_epoch = current_policy_epoch(&grant_store)?;
    let identity = target.module_identity();
    let record = grant_store
        .grant(
            &identity,
            &context,
            target.requested_capabilities,
            policy_epoch,
            None,
        )
        .map_err(|error| format!("failed to persist local host grant: {error}"))?;

    let out = GrantOutput {
        grant_id: &record.grant_id,
        module_id: identity.module_id.as_str(),
        version: identity.version.to_string(),
        target_triple: identity.target_triple.as_str(),
        artifact_digest: identity.artifact_digest.as_hex(),
        trust_root_id: identity.store_trust_root_id.as_str(),
        context_key: execution_context_key(&context),
        policy_epoch: record.policy_epoch.as_u64(),
        capability_epoch: record.capability_epoch.as_u64(),
        granted_capabilities_count: record.capabilities.len(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!("Recorded context-bound host grant:"))?;
        print_line(format_args!("  grant_id         : {}", out.grant_id))?;
        print_line(format_args!(
            "  module           : {}@{}",
            out.module_id, out.version
        ))?;
        print_line(format_args!("  artifact_sha256  : {}", out.artifact_digest))?;
        print_line(format_args!("  context_key      : {}", out.context_key))?;
        print_line(format_args!("  policy_epoch     : {}", out.policy_epoch))?;
        print_line(format_args!(
            "  capability_epoch : {}",
            out.capability_epoch
        ))?;
        print_line(format_args!(
            "  capabilities     : {}",
            out.granted_capabilities_count
        ))?;
    }
    Ok(())
}

/// Find the module in the verified index of a local signed store.
fn resolve_local_target(
    request: &GrantRequest<'_>,
    trust_root_id: StoreTrustRootId,
    store_root: &str,
    pubkey: &str,
) -> AdminResult<SignedTargetEntry> {
    let store_cfg = StoreConfig::from_source(trust_root_id, pubkey.trim(), store_root.trim());
    let trusted_root = store_cfg
        .admit_phase1()
        .map_err(|error| format!("store rejected by Phase 1 policy: {error}"))?;
    let verified_index = trusted_root
        .load_verified_index()
        .map_err(|error| format!("failed to verify store index: {error}"))?;
    verified_index
        .index
        .resolve_target(request.module_id, request.version, &current_target_triple())
        .cloned()
        .map_err(|error| {
            format!(
                "failed to resolve module `{}` in store: {error}",
                request.module_id
            )
        })
}

/// Find the module in the verified metadata of a TUF repository.
async fn resolve_tuf_target(
    request: &GrantRequest<'_>,
    trust_root_id: StoreTrustRootId,
    remote: &TufRemoteOptions<'_>,
    grant_store: &HostGrantStore,
    project_path: Option<&Path>,
) -> AdminResult<SignedTargetEntry> {
    let now = now_unix_secs();
    let tuf_cfg = tuf_remote_config(trust_root_id, remote)?;
    let store_mgr = StoreManager::new(request.data_dir.to_path_buf(), grant_store.clone());
    let tuf_state = open_tuf_state(&store_mgr, project_path)?;
    let client = TufRemoteClient::new(tuf_cfg, tuf_state)
        .map_err(|error| format!("failed to initialize TUF client: {error}"))?;
    let catalog = client
        .sync_verified_targets_at(now)
        .await
        .map_err(|error| format!("failed to verify TUF remote metadata: {error}"))?;
    catalog
        .targets
        .signed
        .resolve_target(request.module_id, request.version, &current_target_triple())
        .cloned()
        .map_err(|error| {
            format!(
                "failed to resolve module `{}` in TUF targets: {error}",
                request.module_id
            )
        })
}
