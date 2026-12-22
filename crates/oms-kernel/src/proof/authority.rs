use vstd::prelude::*;

#[cfg(verus_only)]
use crate::authority::{
    ApprovalBinding, ApprovalContext, DenyReason, PolicyDecision, project_public_event_spec,
    secret_handle_visible_spec,
};
use crate::authority::{
    ApprovalMode, AuthorityLayers, CapabilitySet, InternalEvent, PolicyEvalInput, ResourceScope,
    evaluate_policy, project_public_event, project_unprivileged_public_event,
};
#[cfg(verus_only)]
use crate::ids::{CapabilityEpoch, Digest256, LeaseEpoch, PolicyEpoch, ResourceId};

verus! {

/// Proves that `CapabilitySet::intersect_spec` is the exact greatest lower bound (meet)
/// under `subset_of_spec`: `x ⊆ (a ∩ b) <==> (x ⊆ a && x ⊆ b)`.
pub proof fn lemma_capability_intersect_is_glb(
    x: CapabilitySet,
    a: CapabilitySet,
    b: CapabilitySet,
)
    ensures
        x.subset_of_spec(a.intersect_spec(b)) <==> (x.subset_of_spec(a) && x.subset_of_spec(b)),
{
}

/// Proves exact 6-layer intersection characterization:
/// `requested ⊆ G_effective` iff `requested` is contained in ALL six layers simultaneously.
pub proof fn lemma_effective_authority_exact_six_layer_meet(
    layers: AuthorityLayers,
    requested: CapabilitySet,
)
    ensures
        requested.subset_of_spec(layers.effective_spec()) <==> (
            requested.subset_of_spec(layers.admin)
            && requested.subset_of_spec(layers.user)
            && requested.subset_of_spec(layers.module)
            && requested.subset_of_spec(layers.session)
            && requested.subset_of_spec(layers.parent)
            && requested.subset_of_spec(layers.invocation)
        ),
{
}

/// Proves default-deny: if ANY authority layer is `CapabilitySet::empty()`, no non-empty
/// capability request can be admitted.
pub proof fn lemma_default_deny_when_any_layer_empty(
    layers: AuthorityLayers,
    requested: CapabilitySet,
)
    requires
        requested != CapabilitySet::empty_set_spec(),
        layers.admin == CapabilitySet::empty_set_spec()
            || layers.user == CapabilitySet::empty_set_spec()
            || layers.module == CapabilitySet::empty_set_spec()
            || layers.session == CapabilitySet::empty_set_spec()
            || layers.parent == CapabilitySet::empty_set_spec()
            || layers.invocation == CapabilitySet::empty_set_spec(),
    ensures
        !requested.subset_of_spec(layers.effective_spec()),
{
    lemma_effective_authority_exact_six_layer_meet(layers, requested);
}

/// Proves transitive delegation non-amplification (`G_child ⊆ G_parent ⊆ G_grandparent ==> G_child ⊆ G_grandparent`).
pub proof fn lemma_delegation_non_amplification_transitive(
    grandparent: CapabilitySet,
    parent: CapabilitySet,
    child: CapabilitySet,
)
    requires
        child.subset_of_spec(parent),
        parent.subset_of_spec(grandparent),
    ensures
        child.subset_of_spec(grandparent),
{
}

/// Proves TOCTOU protection (Scenario 5): middleware mutating arguments changes
/// `finalized_op_digest`, strictly invalidating the prior `ApprovalBinding`.
pub proof fn lemma_arg_mutation_invalidates_approval(
    binding: ApprovalBinding,
    ctx: ApprovalContext,
    mutated_op_digest: Digest256,
)
    requires
        binding.matches_context_spec(&ctx),
        mutated_op_digest != ctx.finalized_op_digest,
    ensures
        !binding.matches_context_spec(&(ApprovalContext {
            finalized_op_digest: mutated_op_digest,
            ..ctx
        })),
{
}

/// Proves broker pre-I/O lease fencing (Scenario 10): a stale `lease_epoch` strictly invalidates
/// the prior `ApprovalBinding`.
pub proof fn lemma_stale_lease_epoch_invalidates_approval(
    binding: ApprovalBinding,
    ctx: ApprovalContext,
    new_lease_epoch: LeaseEpoch,
)
    requires
        binding.matches_context_spec(&ctx),
        new_lease_epoch != ctx.lease_epoch,
    ensures
        !binding.matches_context_spec(&(ApprovalContext {
            lease_epoch: new_lease_epoch,
            ..ctx
        })),
{
}

/// Proves resource substitution or policy/capability epoch rotation invalidates prior approval.
pub proof fn lemma_resource_or_epoch_change_invalidates_approval(
    binding: ApprovalBinding,
    ctx: ApprovalContext,
    other_res: ResourceId,
    other_pol: PolicyEpoch,
    other_cap: CapabilityEpoch,
)
    requires
        binding.matches_context_spec(&ctx),
        other_res != ctx.resolved_resource_id,
        other_pol != ctx.policy_epoch,
        other_cap != ctx.capability_epoch,
    ensures
        !binding.matches_context_spec(&(ApprovalContext {
            resolved_resource_id: other_res,
            ..ctx
        })),
        !binding.matches_context_spec(&(ApprovalContext {
            policy_epoch: other_pol,
            ..ctx
        })),
        !binding.matches_context_spec(&(ApprovalContext {
            capability_epoch: other_cap,
            ..ctx
        })),
{
}

/// Verified executable check of policy precedence:
/// - Hard denials (`ToolDeny`, `UserDeny`) ALWAYS beat `RestrictedFolder` even under `Yolo`.
/// - `RestrictedFolder` ALWAYS produces `Prompt { cacheable: false, extension_answerable: false }`
///   even under `Yolo`.
pub fn verified_policy_precedence_witness(
    layers: AuthorityLayers,
    requested: CapabilitySet,
)
    requires
        requested.subset_of_spec(layers.effective_spec()),
{
    let _d_tool = evaluate_policy(&PolicyEvalInput {
        layers,
        requested,
        tool_deny: true,
        user_deny: false,
        restricted_folder: true,
        requires_prompt: false,
        approval_mode: ApprovalMode::Yolo,
    });
    assert(_d_tool == (PolicyDecision::Deny { reason: DenyReason::ToolDeny }));

    let _d_user = evaluate_policy(&PolicyEvalInput {
        layers,
        requested,
        tool_deny: false,
        user_deny: true,
        restricted_folder: true,
        requires_prompt: false,
        approval_mode: ApprovalMode::Yolo,
    });
    assert(_d_user == (PolicyDecision::Deny { reason: DenyReason::UserDeny }));

    let _d_restricted = evaluate_policy(&PolicyEvalInput {
        layers,
        requested,
        tool_deny: false,
        user_deny: false,
        restricted_folder: true,
        requires_prompt: false,
        approval_mode: ApprovalMode::Yolo,
    });
    assert(_d_restricted == (PolicyDecision::Prompt {
        cacheable: false,
        extension_answerable: false,
    }));
}

/// Proves that a public event does not depend on a secret handle that the viewer may not use:
/// two internal events that differ only in such a handle look the same.
pub proof fn lemma_public_event_hides_unauthorized_handle(
    first: InternalEvent,
    second: InternalEvent,
    viewer_caps: CapabilitySet,
)
    requires
        second == (InternalEvent { secret_handle: second.secret_handle, ..first }),
        first.secret_handle.is_some(),
        second.secret_handle.is_some(),
        !secret_handle_visible_spec(first.secret_handle.unwrap(), viewer_caps),
        !secret_handle_visible_spec(second.secret_handle.unwrap(), viewer_caps),
    ensures
        project_public_event_spec(first, viewer_caps) == project_public_event_spec(second, viewer_caps),
{
}

/// Verified executable check of public event secret-stripping projection.
pub fn verified_public_event_projection_witness(internal: InternalEvent) {
    let _pub_ev = project_unprivileged_public_event(&internal);
    assert(_pub_ev.authorized_secret_handle.is_none());

    let wrong_scope = CapabilitySet {
        flags: crate::authority::CapFlags::all(),
        resource_scope: ResourceScope::Any,
        secret_scope: ResourceScope::Empty,
    };
    let _pub_ev2 = project_public_event(&internal, &wrong_scope);
    assert(_pub_ev2.authorized_secret_handle.is_none());
}

} // verus!
