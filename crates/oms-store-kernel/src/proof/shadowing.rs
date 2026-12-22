use vstd::prelude::*;

#[cfg(verus_only)]
use crate::shadowing::{ScopeDecision, ScopeDenyReason, grant_admits_request_spec};
use crate::{
    shadowing::{
        CandidateOrigin, GrantAdmissionRequest, HostGrant, ModuleCandidate, ProjectModuleState,
        evaluate_grant_admission, resolve_project_shadowing,
    },
    types::{Digest256, StoreCapFlags},
};

verus! {

/// **Theorem 1 (Cross-Context Non-Inheritance, RFC-0001 R21 / B5)**:
/// A grant approved in Context A (`ctx_a`) NEVER admits an execution request in Context B (`ctx_b`)
/// whenever `ctx_a != ctx_b`.
pub proof fn lemma_cross_context_grant_never_admits(
    grant: HostGrant,
    req: GrantAdmissionRequest,
)
    requires
        grant.execution_context_id != req.execution_context_id,
    ensures
        !grant_admits_request_spec(grant, req),
{
}

/// **Theorem 2 (Identity & Epoch Binding)**:
/// Any change to `store_trust_root_id`, `publisher_id`, `module_id`, `artifact_digest`,
/// `execution_context_id`, or `policy_epoch` strictly invalidates grant admission.
pub proof fn lemma_identity_or_epoch_mismatch_denies_grant(
    grant: HostGrant,
    req: GrantAdmissionRequest,
)
    requires
        grant.store_trust_root_id != req.store_trust_root_id
            || grant.publisher_id != req.publisher_id
            || grant.module_id != req.module_id
            || grant.artifact_digest != req.artifact_digest
            || grant.execution_context_id != req.execution_context_id
            || grant.policy_epoch != req.policy_epoch
            || grant.revoked
            || !req.requested_caps.subset_of_spec(grant.granted_caps),
    ensures
        !grant_admits_request_spec(grant, req),
{
}

/// **Theorem 3 (Verified Executable Shadowing, Trust Precedence & Disabled-Project Non-Escalation Witness)**:
/// Demonstrates all four key properties in a single executable Verus proof:
/// 1. Grant in Context A is strictly denied in Context B (`CrossContextDenied`).
/// 2. Untrusted project candidate is strictly denied (`TrustVerificationFailed`) without falling back.
/// 3. Trusted + context-granted project candidate cleanly shadows the user candidate (`ProjectScope`).
/// 4. Disabled project module NEVER silently falls back to a more privileged user module
///    (denied both under default fail-closed mode AND under attenuated fallback mode when user caps
///    exceed `project_allowed_policy`), while attenuated fallback succeeds ONLY when user caps are
///    within `project_allowed_policy` and exact-context granted.
pub fn verified_shadowing_and_grants_non_vacuity_witness() {
    let root_id = Digest256::from_u64(1);
    let pub_id = Digest256::from_u64(2);
    let mod_id = Digest256::from_u64(3);
    let dig_proj = Digest256::from_u64(100);
    let dig_user = Digest256::from_u64(200);
    let ctx_a = Digest256::from_u64(10);
    let ctx_b = Digest256::from_u64(20);

    let ro_caps = StoreCapFlags {
        fs_read: true,
        ..StoreCapFlags::empty()
    };
    let rw_caps = StoreCapFlags {
        fs_read: true,
        fs_write: true,
        process_spawn: true,
        ..StoreCapFlags::empty()
    };

    let grant_ctx_a = HostGrant {
        store_trust_root_id: root_id,
        publisher_id: pub_id,
        module_id: mod_id,
        artifact_digest: dig_proj,
        execution_context_id: ctx_a,
        policy_epoch: 1,
        granted_caps: ro_caps,
        revoked: false,
    };

    let req_ctx_b = GrantAdmissionRequest {
        store_trust_root_id: root_id,
        publisher_id: pub_id,
        module_id: mod_id,
        artifact_digest: dig_proj,
        execution_context_id: ctx_b,
        policy_epoch: 1,
        requested_caps: ro_caps,
    };

    // 1. Cross-context grant strictly rejected
    let _d_cross = evaluate_grant_admission(&grant_ctx_a, &req_ctx_b, CandidateOrigin::ProjectScope);
    assert(_d_cross == (ScopeDecision::Denied { reason: ScopeDenyReason::CrossContextDenied }));

    let req_proj_a = GrantAdmissionRequest {
        store_trust_root_id: root_id,
        publisher_id: pub_id,
        module_id: mod_id,
        artifact_digest: dig_proj,
        execution_context_id: ctx_a,
        policy_epoch: 1,
        requested_caps: ro_caps,
    };

    let req_user_priv = GrantAdmissionRequest {
        store_trust_root_id: root_id,
        publisher_id: pub_id,
        module_id: mod_id,
        artifact_digest: dig_user,
        execution_context_id: ctx_a,
        policy_epoch: 1,
        requested_caps: rw_caps,
    };

    let grant_user_priv = HostGrant {
        store_trust_root_id: root_id,
        publisher_id: pub_id,
        module_id: mod_id,
        artifact_digest: dig_user,
        execution_context_id: ctx_a,
        policy_epoch: 1,
        granted_caps: rw_caps,
        revoked: false,
    };

    let mut proj_grants: Vec<HostGrant> = Vec::new();
    proj_grants.push(grant_ctx_a);

    let mut user_grants: Vec<HostGrant> = Vec::new();
    user_grants.push(grant_user_priv);

    proof {
        assert(grant_admits_request_spec(proj_grants@[0], req_proj_a));
        assert(grant_admits_request_spec(user_grants@[0], req_user_priv));
    }

    let user_priv_cand = ModuleCandidate {
        trust_verified: true,
        request: req_user_priv,
        allowed_policy_caps: rw_caps,
    };

    // 2. Untrusted project module is DENIED (never activates and never falls back to user module)
    let untrusted_proj = ModuleCandidate {
        trust_verified: false,
        request: req_proj_a,
        allowed_policy_caps: ro_caps,
    };
    let _d_untrusted = resolve_project_shadowing(
        ctx_a,
        ProjectModuleState::Enabled,
        Some(untrusted_proj),
        &proj_grants,
        ro_caps,
        Some(user_priv_cand),
        &user_grants,
        false,
    );
    assert(_d_untrusted == (ScopeDecision::Denied { reason: ScopeDenyReason::TrustVerificationFailed }));

    // 3. Trusted + exact-context granted project module shadows user module
    let trusted_proj = ModuleCandidate {
        trust_verified: true,
        request: req_proj_a,
        allowed_policy_caps: ro_caps,
    };
    let _d_shadow = resolve_project_shadowing(
        ctx_a,
        ProjectModuleState::Enabled,
        Some(trusted_proj),
        &proj_grants,
        ro_caps,
        Some(user_priv_cand),
        &user_grants,
        false,
    );
    assert(_d_shadow == (ScopeDecision::Admitted {
        source: CandidateOrigin::ProjectScope,
        effective_caps: ro_caps,
        artifact_digest: dig_proj,
    }));

    // 4a. Disabled project module under default policy fails closed (no fallback)
    let _d_disabled_default = resolve_project_shadowing(
        ctx_a,
        ProjectModuleState::Disabled,
        None,
        &proj_grants,
        ro_caps,
        Some(user_priv_cand),
        &user_grants,
        false,
    );
    assert(_d_disabled_default == (ScopeDecision::Denied {
        reason: ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback,
    }));

    // 4b. Disabled project module EVEN with attenuated fallback enabled rejects more-privileged user module!
    let _d_disabled_priv = resolve_project_shadowing(
        ctx_a,
        ProjectModuleState::Disabled,
        None,
        &proj_grants,
        ro_caps,
        Some(user_priv_cand),
        &user_grants,
        true,
    );
    assert(_d_disabled_priv == (ScopeDecision::Denied {
        reason: ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback,
    }));

    // 4c. Disabled project module with attenuated fallback enabled admits user module ONLY when
    //     effective_caps ⊆ project_allowed_policy AND trust + exact-context grant pass!
    let user_attenuated_cand = ModuleCandidate {
        trust_verified: true,
        request: GrantAdmissionRequest {
            requested_caps: ro_caps,
            ..req_user_priv
        },
        allowed_policy_caps: ro_caps,
    };
    proof {
        assert(grant_admits_request_spec(user_grants@[0], user_attenuated_cand.request));
    }
    let _d_disabled_attenuated = resolve_project_shadowing(
        ctx_a,
        ProjectModuleState::Disabled,
        None,
        &proj_grants,
        ro_caps,
        Some(user_attenuated_cand),
        &user_grants,
        true,
    );
    assert(_d_disabled_attenuated == (ScopeDecision::Admitted {
        source: CandidateOrigin::UserScope,
        effective_caps: ro_caps,
        artifact_digest: dig_user,
    }));
}

} // verus!
