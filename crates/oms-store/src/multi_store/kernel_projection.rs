//! Translates modules, contexts and grants into the types of `oms-store-kernel`.

use oms_contracts::{CapabilitySpec, ExecutionContextScope, ModuleIdentity, PolicyEpoch};
use oms_store_kernel::{Digest256, GrantAdmissionRequest, HostGrant, StoreCapFlags};

use crate::{
    clock::now_unix_ms,
    error::StoreError,
    grants::{HostGrantStore, capability_is_satisfied_by, execution_context_key},
    tuf::{artifact_digest_to_kernel, sha256_bytes_to_kernel_digest},
};

/// Map a single [`CapabilitySpec`] onto the 9-bit [`oms_store_kernel::StoreCapFlags`] lattice.
pub fn store_cap_flags_from_spec(spec: &CapabilitySpec) -> StoreCapFlags {
    let mut flags = StoreCapFlags::empty();
    match spec {
        CapabilitySpec::FsRead { .. } => flags.fs_read = true,
        CapabilitySpec::FsWrite { .. } => flags.fs_write = true,
        CapabilitySpec::ProcessSpawn { allow_network, .. } => {
            flags.process_spawn = true;
            if *allow_network {
                flags.network_connect = true;
            }
        }
        CapabilitySpec::NetworkConnect { .. } => flags.network_connect = true,
        CapabilitySpec::SecretUse { .. } => flags.secret_use = true,
        CapabilitySpec::SessionRead { .. } => flags.session_read = true,
        CapabilitySpec::SessionAppend { .. } => flags.session_append = true,
        CapabilitySpec::ArtifactRead { .. } => flags.artifact_read = true,
        CapabilitySpec::Delegate { delegatable, .. } => {
            flags.delegate = true;
            let nested = store_cap_flags_from_specs(delegatable);
            flags = union_store_cap_flags(flags, nested);
        }
    }
    flags
}

/// Map a slice of [`CapabilitySpec`]s onto [`oms_store_kernel::StoreCapFlags`].
pub fn store_cap_flags_from_specs(specs: &[CapabilitySpec]) -> StoreCapFlags {
    let mut acc = StoreCapFlags::empty();
    for spec in specs {
        acc = union_store_cap_flags(acc, store_cap_flags_from_spec(spec));
    }
    acc
}

fn union_store_cap_flags(left: StoreCapFlags, right: StoreCapFlags) -> StoreCapFlags {
    StoreCapFlags::from_bitmask(left.to_bitmask() | right.to_bitmask())
}

/// Deterministically hash an [`ExecutionContextScope`] into a [`Digest256`].
pub fn context_to_kernel_digest(context: &ExecutionContextScope) -> Digest256 {
    let key = execution_context_key(context);
    sha256_bytes_to_kernel_digest(key.as_bytes())
}

fn module_identity_discriminator_digest(identity: &ModuleIdentity) -> Digest256 {
    let composite = format!(
        "{}\0{}\0{}\0{:?}",
        identity.module_id.as_str(),
        identity.version,
        identity.target_triple.as_str(),
        identity.transport,
    );
    sha256_bytes_to_kernel_digest(composite.as_bytes())
}

/// Build a Verus-verified [`GrantAdmissionRequest`] binding the exact cryptographic
/// [`ModuleIdentity`], `active_context`, `policy_epoch`, and requested capabilities.
pub fn build_kernel_grant_request(
    identity: &ModuleIdentity,
    active_context: &ExecutionContextScope,
    policy_epoch: PolicyEpoch,
    requested_caps: &[CapabilitySpec],
) -> Result<GrantAdmissionRequest, StoreError> {
    Ok(GrantAdmissionRequest {
        store_trust_root_id: sha256_bytes_to_kernel_digest(
            identity.store_trust_root_id.as_str().as_bytes(),
        ),
        publisher_id: sha256_bytes_to_kernel_digest(identity.publisher_id.as_str().as_bytes()),
        module_id: module_identity_discriminator_digest(identity),
        artifact_digest: artifact_digest_to_kernel(&identity.artifact_digest)?,
        execution_context_id: context_to_kernel_digest(active_context),
        policy_epoch: policy_epoch.as_u64(),
        requested_caps: store_cap_flags_from_specs(requested_caps),
    })
}

/// Project all persisted [`HostGrantStore`] records into [`oms_store_kernel::HostGrant`]
/// entries for `oms_store_kernel::resolve_project_shadowing`, preserving both coarse
/// 9-permission [`StoreCapFlags`] and fine-grained [`CapabilitySpec`] handle/subpath/expiry rules.
pub fn project_host_grants_for_candidate(
    grant_store: &HostGrantStore,
    requested_caps: &[CapabilitySpec],
) -> Result<Vec<HostGrant>, StoreError> {
    let records = grant_store.list_all_grants()?;
    let now_ms = now_unix_ms();
    let mut out = Vec::with_capacity(records.len());

    for rec in records {
        let expired = rec.expires_at_unix_ms.is_some_and(|exp| now_ms >= exp);
        let revoked = rec.revoked_at_unix_secs.is_some() || expired;

        // Enforce fine-grained resource handle / subpath / byte-limit containment:
        // if a grant has matching coarse permission kind (e.g. `FsRead`) on a DIFFERENT root
        // handle, mask out the unsatisfied permission bit so `oms-store-kernel` denies with
        // `InsufficientCapabilities`.
        let all_fine_grained_satisfied = requested_caps
            .iter()
            .all(|req| capability_is_satisfied_by(req, &rec.capabilities));

        let granted_caps = if all_fine_grained_satisfied {
            store_cap_flags_from_specs(&rec.capabilities)
        } else {
            let mut satisfied_specs = Vec::new();
            for req in requested_caps {
                if capability_is_satisfied_by(req, &rec.capabilities) {
                    satisfied_specs.push(req.clone());
                }
            }
            store_cap_flags_from_specs(&satisfied_specs)
        };

        out.push(HostGrant {
            store_trust_root_id: sha256_bytes_to_kernel_digest(
                rec.identity.store_trust_root_id.as_str().as_bytes(),
            ),
            publisher_id: sha256_bytes_to_kernel_digest(
                rec.identity.publisher_id.as_str().as_bytes(),
            ),
            module_id: module_identity_discriminator_digest(&rec.identity),
            artifact_digest: artifact_digest_to_kernel(&rec.identity.artifact_digest)?,
            execution_context_id: context_to_kernel_digest(&rec.execution_context_scope),
            policy_epoch: rec.policy_epoch.as_u64(),
            granted_caps,
            revoked,
        });
    }

    Ok(out)
}
