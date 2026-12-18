use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

use crate::types::{Digest256, StoreCapFlags};

verus! {

/// Locally trusted, context-bound Host Grant record (RFC-0001 §5.2, R21, B5).
///
/// Binds the exact cryptographic identity tuple together with `execution_context_id`,
/// `policy_epoch`, and `granted_caps`.
#[derive(Debug, Clone, Copy)]
pub struct HostGrant {
    pub store_trust_root_id: Digest256,
    pub publisher_id: Digest256,
    pub module_id: Digest256,
    pub artifact_digest: Digest256,
    pub execution_context_id: Digest256,
    pub policy_epoch: u64,
    pub granted_caps: StoreCapFlags,
    pub revoked: bool,
}

/// Grant admission request evaluated against local host grants.
#[derive(Debug, Clone, Copy)]
pub struct GrantAdmissionRequest {
    pub store_trust_root_id: Digest256,
    pub publisher_id: Digest256,
    pub module_id: Digest256,
    pub artifact_digest: Digest256,
    pub execution_context_id: Digest256,
    pub policy_epoch: u64,
    pub requested_caps: StoreCapFlags,
}

/// Origin scope of an admitted module candidate.
#[derive(Debug, Clone, Copy)]
pub enum CandidateOrigin {
    ProjectScope,
    UserScope,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for CandidateOrigin {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for CandidateOrigin {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (CandidateOrigin::ProjectScope, CandidateOrigin::ProjectScope) => true,
            (CandidateOrigin::UserScope, CandidateOrigin::UserScope) => true,
            _ => false,
        }
    }
}

impl Eq for CandidateOrigin {}

/// Configuration state of a module within the active project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectModuleState {
    /// Project does not configure or override this module.
    NotConfigured,
    /// Project explicitly disables this module.
    Disabled,
    /// Project declares an active candidate (must pass trust & exact-context grant checks).
    Enabled,
}

/// Candidate module evaluated during project shadowing resolution.
#[derive(Debug, Clone, Copy)]
pub struct ModuleCandidate {
    /// `true` iff TUF / cryptographic root + target digest verification succeeded.
    pub trust_verified: bool,
    /// Exact identity, execution context, policy epoch, and requested capability set.
    pub request: GrantAdmissionRequest,
    /// Policy cap ceiling allowed for this candidate scope.
    pub allowed_policy_caps: StoreCapFlags,
}

/// Typed denial reason returned by [`ScopeDecision::Denied`].
#[derive(Debug, Clone, Copy)]
pub enum ScopeDenyReason {
    /// Candidate failed TUF / local cryptographic trust verification.
    TrustVerificationFailed,
    /// Grant has been revoked.
    GrantRevoked,
    /// `store_trust_root_id` mismatch.
    StoreTrustRootMismatch,
    /// `publisher_id` mismatch.
    PublisherMismatch,
    /// `module_id` mismatch.
    ModuleIdMismatch,
    /// `artifact_digest` mismatch.
    ArtifactDigestMismatch,
    /// Grant belongs to a different execution context (`ctx_a != ctx_b`; RFC-0001 R21 / B5).
    CrossContextDenied,
    /// Grant policy epoch does not match current policy epoch.
    PolicyEpochMismatch,
    /// Requested capabilities exceed granted capabilities or policy ceiling.
    InsufficientCapabilities,
    /// Disabled project module blocks silent fallback to a more privileged user module.
    DisabledProjectBlocksPrivilegedFallback,
    /// No eligible candidate or grant was available.
    NoEligibleCandidate,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ScopeDenyReason {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ScopeDenyReason {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (ScopeDenyReason::TrustVerificationFailed, ScopeDenyReason::TrustVerificationFailed) => true,
            (ScopeDenyReason::GrantRevoked, ScopeDenyReason::GrantRevoked) => true,
            (ScopeDenyReason::StoreTrustRootMismatch, ScopeDenyReason::StoreTrustRootMismatch) => true,
            (ScopeDenyReason::PublisherMismatch, ScopeDenyReason::PublisherMismatch) => true,
            (ScopeDenyReason::ModuleIdMismatch, ScopeDenyReason::ModuleIdMismatch) => true,
            (ScopeDenyReason::ArtifactDigestMismatch, ScopeDenyReason::ArtifactDigestMismatch) => true,
            (ScopeDenyReason::CrossContextDenied, ScopeDenyReason::CrossContextDenied) => true,
            (ScopeDenyReason::PolicyEpochMismatch, ScopeDenyReason::PolicyEpochMismatch) => true,
            (ScopeDenyReason::InsufficientCapabilities, ScopeDenyReason::InsufficientCapabilities) => true,
            (ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback, ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback) => true,
            (ScopeDenyReason::NoEligibleCandidate, ScopeDenyReason::NoEligibleCandidate) => true,
            _ => false,
        }
    }
}

impl Eq for ScopeDenyReason {}

/// Decision returned by grant admission and project shadowing evaluation.
#[derive(Debug, Clone, Copy)]
pub enum ScopeDecision {
    Admitted {
        source: CandidateOrigin,
        effective_caps: StoreCapFlags,
        artifact_digest: Digest256,
    },
    Denied {
        reason: ScopeDenyReason,
    },
}

impl ScopeDecision {
    pub open spec fn is_admitted_spec(self) -> bool {
        match self {
            ScopeDecision::Admitted { .. } => true,
            ScopeDecision::Denied { .. } => false,
        }
    }

    pub open spec fn is_denied_spec(self) -> bool {
        !self.is_admitted_spec()
    }

    pub fn is_admitted(&self) -> (res: bool)
        ensures
            res == self.is_admitted_spec(),
    {
        match self {
            ScopeDecision::Admitted { .. } => true,
            ScopeDecision::Denied { .. } => false,
        }
    }

    pub fn is_denied(&self) -> (res: bool)
        ensures
            res == self.is_denied_spec(),
    {
        !self.is_admitted()
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ScopeDecision {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ScopeDecision {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (
                ScopeDecision::Admitted {
                    source: s1,
                    effective_caps: c1,
                    artifact_digest: d1,
                },
                ScopeDecision::Admitted {
                    source: s2,
                    effective_caps: c2,
                    artifact_digest: d2,
                },
            ) => *s1 == *s2 && *c1 == *c2 && d1.equals(d2),
            (
                ScopeDecision::Denied { reason: r1 },
                ScopeDecision::Denied { reason: r2 },
            ) => *r1 == *r2,
            _ => false,
        }
    }
}

impl Eq for ScopeDecision {}

/// Pure spec predicate: exact 6-tuple binding + non-revoked + capability subset check.
pub open spec fn grant_admits_request_spec(
    grant: HostGrant,
    req: GrantAdmissionRequest,
) -> bool {
    &&& !grant.revoked
    &&& grant.store_trust_root_id == req.store_trust_root_id
    &&& grant.publisher_id == req.publisher_id
    &&& grant.module_id == req.module_id
    &&& grant.artifact_digest == req.artifact_digest
    &&& grant.execution_context_id == req.execution_context_id
    &&& grant.policy_epoch == req.policy_epoch
    &&& req.requested_caps.subset_of_spec(grant.granted_caps)
}

/// Pure spec predicate: some grant in `grants` admits `req`.
pub open spec fn any_grant_admits_spec(
    grants: Seq<HostGrant>,
    req: GrantAdmissionRequest,
) -> bool {
    exists|i: int| 0 <= i < grants.len() && grant_admits_request_spec(#[trigger] grants[i], req)
}

/// Evaluate a single context-bound `HostGrant` against `req` (RFC-0001 §5.2, R21, B5).
///
/// Proves exact equivalence with [`grant_admits_request_spec`]:
/// any mismatch on `store_trust_root_id`, `publisher_id`, `module_id`, `artifact_digest`,
/// `execution_context_id`, `policy_epoch`, revocation, or `requested_caps ⊈ granted_caps`
/// strictly returns [`ScopeDecision::Denied`].
pub fn evaluate_grant_admission(
    grant: &HostGrant,
    req: &GrantAdmissionRequest,
    source: CandidateOrigin,
) -> (res: ScopeDecision)
    ensures
        res.is_admitted_spec() <==> grant_admits_request_spec(*grant, *req),
        grant.execution_context_id != req.execution_context_id ==> res.is_denied_spec(),
        (!grant.revoked
            && grant.store_trust_root_id == req.store_trust_root_id
            && grant.publisher_id == req.publisher_id
            && grant.module_id == req.module_id
            && grant.artifact_digest == req.artifact_digest
            && grant.execution_context_id != req.execution_context_id) ==> (
            res == (ScopeDecision::Denied { reason: ScopeDenyReason::CrossContextDenied })
        ),
        res.is_admitted_spec() ==> (
            res == (ScopeDecision::Admitted {
                source,
                effective_caps: req.requested_caps,
                artifact_digest: req.artifact_digest,
            })
        ),
{
    if grant.revoked {
        return ScopeDecision::Denied { reason: ScopeDenyReason::GrantRevoked };
    }
    if !grant.store_trust_root_id.equals(&req.store_trust_root_id) {
        return ScopeDecision::Denied { reason: ScopeDenyReason::StoreTrustRootMismatch };
    }
    if !grant.publisher_id.equals(&req.publisher_id) {
        return ScopeDecision::Denied { reason: ScopeDenyReason::PublisherMismatch };
    }
    if !grant.module_id.equals(&req.module_id) {
        return ScopeDecision::Denied { reason: ScopeDenyReason::ModuleIdMismatch };
    }
    if !grant.artifact_digest.equals(&req.artifact_digest) {
        return ScopeDecision::Denied { reason: ScopeDenyReason::ArtifactDigestMismatch };
    }
    if !grant.execution_context_id.equals(&req.execution_context_id) {
        return ScopeDecision::Denied { reason: ScopeDenyReason::CrossContextDenied };
    }
    if grant.policy_epoch != req.policy_epoch {
        return ScopeDecision::Denied { reason: ScopeDenyReason::PolicyEpochMismatch };
    }
    if !req.requested_caps.subset_of(&grant.granted_caps) {
        return ScopeDecision::Denied { reason: ScopeDenyReason::InsufficientCapabilities };
    }

    ScopeDecision::Admitted {
        source,
        effective_caps: req.requested_caps,
        artifact_digest: req.artifact_digest,
    }
}

/// Evaluate a slice of local host grants against `req`.
///
/// Admits iff at least one non-revoked grant matches ALL 6 identity/context/epoch fields AND
/// covers `req.requested_caps`. If grants exist for the exact artifact in OTHER contexts only,
/// surfaces [`ScopeDenyReason::CrossContextDenied`].
pub fn evaluate_grant_store_admission(
    grants: &[HostGrant],
    req: &GrantAdmissionRequest,
    source: CandidateOrigin,
) -> (res: ScopeDecision)
    ensures
        res.is_admitted_spec() <==> any_grant_admits_spec(grants@, *req),
        (forall|i: int|
            0 <= i < grants@.len()
                ==> #[trigger] grants@[i].execution_context_id != req.execution_context_id)
            ==> res.is_denied_spec(),
        res.is_admitted_spec() ==> (
            res == (ScopeDecision::Admitted {
                source,
                effective_caps: req.requested_caps,
                artifact_digest: req.artifact_digest,
            })
        ),
{
    let mut saw_cross_context = false;
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            0 <= i <= grants.len(),
            forall|k: int| 0 <= k < i ==> !grant_admits_request_spec(#[trigger] grants@[k], *req),
        decreases grants.len() - i,
    {
        let decision = evaluate_grant_admission(&grants[i], req, source);
        match decision {
            ScopeDecision::Admitted {
                source: s,
                effective_caps,
                artifact_digest,
            } => {
                assert(grant_admits_request_spec(grants@[i as int], *req));
                return ScopeDecision::Admitted {
                    source: s,
                    effective_caps,
                    artifact_digest,
                };
            }
            ScopeDecision::Denied { reason } => {
                if reason == ScopeDenyReason::CrossContextDenied {
                    saw_cross_context = true;
                }
            }
        }
        i = i + 1;
    }

    if saw_cross_context {
        ScopeDecision::Denied { reason: ScopeDenyReason::CrossContextDenied }
    } else {
        ScopeDecision::Denied { reason: ScopeDenyReason::NoEligibleCandidate }
    }
}

/// Evaluate project shadowing, trust precedence, context-bound grants, and disabled-project
/// non-escalation policy (RFC-0001 §5.2, R21, B5).
///
/// Guarantees:
/// 1. **Exact Context Binding**: No candidate is admitted unless its request binds
///    `active_context_id` AND an exact-context grant in its grant table admits the request.
/// 2. **Trust & Grant Precedence Over Shadowing**: When `project_state == Enabled`, project
///    shadowing admits the project candidate ONLY after `trust_verified == true`, exact-context
///    grant admission, and policy ceiling verification succeed. A failing project candidate NEVER
///    silently falls back to the user candidate.
/// 3. **Disabled Project Non-Escalation**: When `project_state == Disabled`, if
///    `!allow_attenuated_fallback_on_disable`, resolution ALWAYS fails closed with
///    `DisabledProjectBlocksPrivilegedFallback`. Even when `allow_attenuated_fallback_on_disable`
///    is `true`, a user candidate whose capabilities are NOT a subset of `project_allowed_policy`
///    is strictly DENIED (`DisabledProjectBlocksPrivilegedFallback`).
pub fn resolve_project_shadowing(
    active_context_id: Digest256,
    project_state: ProjectModuleState,
    project_candidate: Option<ModuleCandidate>,
    project_grants: &[HostGrant],
    project_allowed_policy: StoreCapFlags,
    user_candidate: Option<ModuleCandidate>,
    user_grants: &[HostGrant],
    allow_attenuated_fallback_on_disable: bool,
) -> (res: ScopeDecision)
    ensures
        // Invariant A: Every Admitted decision respects active_context_id, trust_verified,
        // exact-context grant admission, and project_allowed_policy!
        match res {
            ScopeDecision::Denied { .. } => true,
            ScopeDecision::Admitted {
                source,
                effective_caps,
                artifact_digest,
            } => {
                &&& effective_caps.subset_of_spec(project_allowed_policy)
                &&& match source {
                    CandidateOrigin::ProjectScope => {
                        &&& project_state == ProjectModuleState::Enabled
                        &&& project_candidate.is_some()
                        &&& project_candidate.unwrap().trust_verified
                        &&& project_candidate.unwrap().request.execution_context_id == active_context_id
                        &&& any_grant_admits_spec(project_grants@, project_candidate.unwrap().request)
                        &&& effective_caps == project_candidate.unwrap().request.requested_caps
                        &&& effective_caps.subset_of_spec(project_candidate.unwrap().allowed_policy_caps)
                        &&& artifact_digest == project_candidate.unwrap().request.artifact_digest
                    }
                    CandidateOrigin::UserScope => {
                        &&& (project_state == ProjectModuleState::NotConfigured
                            || (project_state == ProjectModuleState::Disabled
                                && allow_attenuated_fallback_on_disable))
                        &&& user_candidate.is_some()
                        &&& user_candidate.unwrap().trust_verified
                        &&& user_candidate.unwrap().request.execution_context_id == active_context_id
                        &&& any_grant_admits_spec(user_grants@, user_candidate.unwrap().request)
                        &&& effective_caps == user_candidate.unwrap().request.requested_caps
                        &&& effective_caps.subset_of_spec(user_candidate.unwrap().allowed_policy_caps)
                        &&& artifact_digest == user_candidate.unwrap().request.artifact_digest
                    }
                }
            }
        },
        // Invariant B: Disabled project with default fail-closed policy ALWAYS denies.
        (project_state == ProjectModuleState::Disabled && !allow_attenuated_fallback_on_disable) ==> (
            res == (ScopeDecision::Denied {
                reason: ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback,
            })
        ),
        // Invariant C: Disabled project NEVER falls back to a user candidate with capabilities
        // exceeding `project_allowed_policy`.
        (project_state == ProjectModuleState::Disabled
            && user_candidate.is_some()
            && !user_candidate.unwrap().request.requested_caps.subset_of_spec(project_allowed_policy))
            ==> res.is_denied_spec(),
        (project_state == ProjectModuleState::Disabled
            && allow_attenuated_fallback_on_disable
            && user_candidate.is_some()
            && user_candidate.unwrap().trust_verified
            && user_candidate.unwrap().request.execution_context_id == active_context_id
            && !user_candidate.unwrap().request.requested_caps.subset_of_spec(project_allowed_policy)) ==> (
            res == (ScopeDecision::Denied {
                reason: ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback,
            })
        ),
        // Invariant D: Enabled project with failed trust or failed context grant NEVER falls back
        // to user candidate.
        (project_state == ProjectModuleState::Enabled
            && project_candidate.is_some()
            && !project_candidate.unwrap().trust_verified) ==> (
            res == (ScopeDecision::Denied {
                reason: ScopeDenyReason::TrustVerificationFailed,
            })
        ),
        (project_state == ProjectModuleState::Enabled
            && project_candidate.is_some()
            && (!project_candidate.unwrap().trust_verified
                || project_candidate.unwrap().request.execution_context_id != active_context_id
                || !any_grant_admits_spec(project_grants@, project_candidate.unwrap().request)))
            ==> res.is_denied_spec(),
        // Invariant E: Completeness of valid project shadowing and valid attenuated fallback.
        (project_state == ProjectModuleState::Enabled
            && project_candidate.is_some()
            && project_candidate.unwrap().trust_verified
            && project_candidate.unwrap().request.execution_context_id == active_context_id
            && any_grant_admits_spec(project_grants@, project_candidate.unwrap().request)
            && project_candidate.unwrap().request.requested_caps.subset_of_spec(project_candidate.unwrap().allowed_policy_caps)
            && project_candidate.unwrap().request.requested_caps.subset_of_spec(project_allowed_policy)) ==> (
            res == (ScopeDecision::Admitted {
                source: CandidateOrigin::ProjectScope,
                effective_caps: project_candidate.unwrap().request.requested_caps,
                artifact_digest: project_candidate.unwrap().request.artifact_digest,
            })
        ),
        (project_state == ProjectModuleState::Disabled
            && allow_attenuated_fallback_on_disable
            && user_candidate.is_some()
            && user_candidate.unwrap().trust_verified
            && user_candidate.unwrap().request.execution_context_id == active_context_id
            && user_candidate.unwrap().request.requested_caps.subset_of_spec(project_allowed_policy)
            && user_candidate.unwrap().request.requested_caps.subset_of_spec(user_candidate.unwrap().allowed_policy_caps)
            && any_grant_admits_spec(user_grants@, user_candidate.unwrap().request)) ==> (
            res == (ScopeDecision::Admitted {
                source: CandidateOrigin::UserScope,
                effective_caps: user_candidate.unwrap().request.requested_caps,
                artifact_digest: user_candidate.unwrap().request.artifact_digest,
            })
        ),
{
    match project_state {
        ProjectModuleState::Enabled => {
            let proj = match project_candidate {
                Some(c) => c,
                None => {
                    return ScopeDecision::Denied {
                        reason: ScopeDenyReason::NoEligibleCandidate,
                    };
                }
            };
            if !proj.trust_verified {
                return ScopeDecision::Denied {
                    reason: ScopeDenyReason::TrustVerificationFailed,
                };
            }
            if !proj.request.execution_context_id.equals(&active_context_id) {
                return ScopeDecision::Denied {
                    reason: ScopeDenyReason::CrossContextDenied,
                };
            }
            match evaluate_grant_store_admission(
                project_grants,
                &proj.request,
                CandidateOrigin::ProjectScope,
            ) {
                ScopeDecision::Denied { reason } => return ScopeDecision::Denied { reason },
                ScopeDecision::Admitted { .. } => {}
            }
            if !proj.request.requested_caps.subset_of(&proj.allowed_policy_caps)
                || !proj.request.requested_caps.subset_of(&project_allowed_policy)
            {
                return ScopeDecision::Denied {
                    reason: ScopeDenyReason::InsufficientCapabilities,
                };
            }
            ScopeDecision::Admitted {
                source: CandidateOrigin::ProjectScope,
                effective_caps: proj.request.requested_caps,
                artifact_digest: proj.request.artifact_digest,
            }
        }
        ProjectModuleState::Disabled => {
            if !allow_attenuated_fallback_on_disable {
                return ScopeDecision::Denied {
                    reason: ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback,
                };
            }
            let user = match user_candidate {
                Some(c) => c,
                None => {
                    return ScopeDecision::Denied {
                        reason: ScopeDenyReason::NoEligibleCandidate,
                    };
                }
            };
            if !user.trust_verified {
                return ScopeDecision::Denied {
                    reason: ScopeDenyReason::TrustVerificationFailed,
                };
            }
            if !user.request.execution_context_id.equals(&active_context_id) {
                return ScopeDecision::Denied {
                    reason: ScopeDenyReason::CrossContextDenied,
                };
            }
            // Non-escalation: disabled project module NEVER falls back to a more privileged user module.
            if !user.request.requested_caps.subset_of(&project_allowed_policy)
                || !user.request.requested_caps.subset_of(&user.allowed_policy_caps)
            {
                return ScopeDecision::Denied {
                    reason: ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback,
                };
            }
            match evaluate_grant_store_admission(
                user_grants,
                &user.request,
                CandidateOrigin::UserScope,
            ) {
                ScopeDecision::Denied { reason } => ScopeDecision::Denied { reason },
                ScopeDecision::Admitted {
                    source,
                    effective_caps,
                    artifact_digest,
                } => ScopeDecision::Admitted {
                    source,
                    effective_caps,
                    artifact_digest,
                },
            }
        }
        ProjectModuleState::NotConfigured => {
            let user = match user_candidate {
                Some(c) => c,
                None => {
                    return ScopeDecision::Denied {
                        reason: ScopeDenyReason::NoEligibleCandidate,
                    };
                }
            };
            if !user.trust_verified {
                return ScopeDecision::Denied {
                    reason: ScopeDenyReason::TrustVerificationFailed,
                };
            }
            if !user.request.execution_context_id.equals(&active_context_id) {
                return ScopeDecision::Denied {
                    reason: ScopeDenyReason::CrossContextDenied,
                };
            }
            if !user.request.requested_caps.subset_of(&project_allowed_policy)
                || !user.request.requested_caps.subset_of(&user.allowed_policy_caps)
            {
                return ScopeDecision::Denied {
                    reason: ScopeDenyReason::InsufficientCapabilities,
                };
            }
            match evaluate_grant_store_admission(
                user_grants,
                &user.request,
                CandidateOrigin::UserScope,
            ) {
                ScopeDecision::Denied { reason } => ScopeDecision::Denied { reason },
                ScopeDecision::Admitted {
                    source,
                    effective_caps,
                    artifact_digest,
                } => ScopeDecision::Admitted {
                    source,
                    effective_caps,
                    artifact_digest,
                },
            }
        }
    }
}

} // verus!
