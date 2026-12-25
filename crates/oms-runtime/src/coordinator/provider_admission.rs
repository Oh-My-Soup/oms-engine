//! Admission of provider requests: policy, approval binding and the check before I/O
//! (RFC-0001 §2.2, §4.3).

use oms_contracts::{
    CapabilitySpec, ContentDigest, EffectId, NetworkProtocol, RedirectPolicy, SecretHandleId,
};
use oms_kernel::{
    ApprovalBinding, ApprovalChannel, ApprovalContext, ApprovalMode, AuthorityLayers, CapFlags,
    CapabilitySet, InvocationId, PolicyDecision, PolicyEvalInput, ResourceId, ResourceScope,
    admit_capability, evaluate_policy,
};
use oms_security_runtime::LiveEpochs;

use super::session::SessionCoordinator;
use crate::{
    error::RuntimeError,
    kernel_bridge::{
        canonical_resource_id, canonical_tool_id, capability_set_from_spec, digest256_from_bytes,
        digest256_from_content_digest, to_kernel_branch_id, to_kernel_capability_epoch,
        to_kernel_lease_epoch, to_kernel_policy_epoch, to_kernel_session_id,
        unbounded_authority_layers,
    },
};

/// What a provider module may ever hold: connections, and secrets that the broker injects.
const PROVIDER_MODULE_FLAGS: CapFlags = CapFlags {
    network_connect: true,
    secret_use: true,
    ..CapFlags::empty()
};

/// Permission to send one request plan, bound to the epochs at which it was given.
#[derive(Debug)]
pub(super) struct ProviderApproval {
    effect_id: EffectId,
    provider_id: String,
    resource_id: ResourceId,
    plan_digest: ContentDigest,
    granted_at: LiveEpochs,
    binding: ApprovalBinding,
}

impl SessionCoordinator {
    /// Evaluate what `provider_id` + `capabilities` need through the kernel and bind the approval
    /// to the plan (used for primary, fallback, and auxiliary provider targets).
    ///
    /// If the session declares capabilities for its provider, every other target must declare its
    /// own. The `admin` layer could not check a target without them.
    pub(super) fn authorize_provider_request_for(
        &self,
        provider_id: &str,
        capabilities: &[CapabilitySpec],
        effect_id: EffectId,
        plan_digest: &ContentDigest,
    ) -> Result<ProviderApproval, RuntimeError> {
        if capabilities.is_empty() && !self.provider_capabilities.is_empty() {
            return Err(RuntimeError::CapabilityDenied(format!(
                "provider `{provider_id}` declares no capabilities, but this session restricts its provider; declare them with `with_capabilities`"
            )));
        }
        let layers = AuthorityLayers {
            admin: self.authority_layers.admin,
            module: CapabilitySet {
                flags: PROVIDER_MODULE_FLAGS,
                resource_scope: ResourceScope::Any,
                secret_scope: ResourceScope::Any,
            },
            ..unbounded_authority_layers()
        };
        for spec in capabilities {
            let requested = capability_set_from_spec(spec);
            let decision = evaluate_policy(&PolicyEvalInput {
                layers,
                requested,
                tool_deny: false,
                user_deny: false,
                restricted_folder: false,
                requires_prompt: false,
                approval_mode: ApprovalMode::Default,
            });
            if !matches!(decision, PolicyDecision::Allow)
                || admit_capability(&layers, &requested).is_err()
            {
                return Err(RuntimeError::CapabilityDenied(format!(
                    "provider `{provider_id}` may not use {}",
                    describe(spec)
                )));
            }
        }

        self.tools.refresh_epochs(&self.epochs)?;
        let mut granted_at = self.epochs.current();
        granted_at.lease_epoch = self.writer_lease_epoch;
        let resource_id = provider_resource_id_for(capabilities);
        let binding = ApprovalBinding::mint(
            ApprovalChannel::TrustedApprovalUi,
            self.provider_approval_context(
                provider_id,
                resource_id,
                effect_id,
                plan_digest,
                granted_at,
            ),
        )?;
        Ok(ProviderApproval {
            effect_id,
            provider_id: provider_id.to_owned(),
            resource_id,
            plan_digest: plan_digest.clone(),
            granted_at,
            binding,
        })
    }

    /// Check the approval against the live epochs, right before the request is sent.
    pub(super) fn revalidate_provider_request(
        &self,
        approval: &ProviderApproval,
    ) -> Result<(), RuntimeError> {
        self.tools.refresh_epochs(&self.epochs)?;
        let LiveEpochs {
            lease_epoch,
            policy_epoch,
            capability_epoch,
        } = approval.granted_at;
        self.epochs
            .validate(lease_epoch, policy_epoch, capability_epoch)?;
        let live = self.provider_approval_context(
            &approval.provider_id,
            approval.resource_id,
            approval.effect_id,
            &approval.plan_digest,
            self.epochs.current(),
        );
        approval.binding.revalidate(&live)?;
        Ok(())
    }

    fn provider_approval_context(
        &self,
        provider_id: &str,
        resolved_resource_id: ResourceId,
        effect_id: EffectId,
        plan_digest: &ContentDigest,
        epochs: LiveEpochs,
    ) -> ApprovalContext {
        ApprovalContext {
            module_digest_id: digest256_from_bytes(provider_id.as_bytes()),
            tool_id: canonical_tool_id(provider_id),
            finalized_op_digest: digest256_from_content_digest(plan_digest),
            resolved_resource_id,
            invocation_id: InvocationId::new(effect_id.as_u64()),
            session_id: to_kernel_session_id(self.session_id),
            branch_id: to_kernel_branch_id(self.branch_id),
            lease_epoch: to_kernel_lease_epoch(epochs.lease_epoch),
            policy_epoch: to_kernel_policy_epoch(epochs.policy_epoch),
            capability_epoch: to_kernel_capability_epoch(epochs.capability_epoch),
        }
    }
}

/// The origin that the provider connects to, or 0 if the program did not declare one.
fn provider_resource_id_for(capabilities: &[CapabilitySpec]) -> ResourceId {
    let origin = capabilities.iter().find_map(|spec| match spec {
        CapabilitySpec::NetworkConnect { origin, .. } => Some(origin),
        CapabilitySpec::FsRead { .. }
        | CapabilitySpec::FsWrite { .. }
        | CapabilitySpec::ProcessSpawn { .. }
        | CapabilitySpec::SecretUse { .. }
        | CapabilitySpec::SessionRead { .. }
        | CapabilitySpec::SessionAppend { .. }
        | CapabilitySpec::ArtifactRead { .. }
        | CapabilitySpec::Delegate { .. } => None,
    });
    ResourceId::new(origin.map_or(0, |name| canonical_resource_id("origin", name)))
}

/// Baseline provider admission capabilities (`NetworkConnect` + `SecretUse`) enforced fail-closed
/// whenever an outbound provider summarizer declares an empty capability set.
pub(super) fn default_provider_summarizer_capabilities(
    provider_id: &str,
) -> Result<Vec<CapabilitySpec>, RuntimeError> {
    let origin = format!("https://{provider_id}");
    let secret_handle = SecretHandleId::new("provider-credential")?;
    Ok(vec![
        CapabilitySpec::NetworkConnect {
            origin: origin.clone(),
            protocol: NetworkProtocol::Https,
            redirect_policy: RedirectPolicy::DenyAll,
        },
        CapabilitySpec::SecretUse {
            secret_handle,
            destination_origin: origin,
            operation: "compaction_summarize".to_owned(),
        },
    ])
}

fn describe(spec: &CapabilitySpec) -> String {
    match spec {
        CapabilitySpec::NetworkConnect { origin, .. } => format!("network origin `{origin}`"),
        CapabilitySpec::SecretUse {
            secret_handle,
            destination_origin,
            ..
        } => format!(
            "secret `{}` for `{destination_origin}`",
            secret_handle.as_str()
        ),
        _ => "a capability other than network and secrets".to_owned(),
    }
}
