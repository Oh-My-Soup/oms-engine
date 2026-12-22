use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

use crate::ids::{
    BranchId, CapabilityEpoch, Digest256, EffectId, InvocationId, KernelError, LeaseEpoch,
    PolicyEpoch, ResourceId, SecretHandleId, SessionId, ToolId, TurnId,
};

verus! {

/// Compact 9-permission capability bitset (RFC-0001 §4.3).
///
/// Represented as explicit boolean fields for instant Z3 reasoning, with verified `to_bitmask`
/// / `from_bitmask` conversions for compact serialization.
#[derive(Debug, Clone, Copy)]
pub struct CapFlags {
    pub fs_read: bool,
    pub fs_write: bool,
    pub process_spawn: bool,
    pub network_connect: bool,
    pub secret_use: bool,
    pub session_read: bool,
    pub session_append: bool,
    pub artifact_read: bool,
    pub delegate: bool,
}

impl CapFlags {
    pub const BIT_FS_READ: u16 = 1u16 << 0;
    pub const BIT_FS_WRITE: u16 = 1u16 << 1;
    pub const BIT_PROCESS_SPAWN: u16 = 1u16 << 2;
    pub const BIT_NETWORK_CONNECT: u16 = 1u16 << 3;
    pub const BIT_SECRET_USE: u16 = 1u16 << 4;
    pub const BIT_SESSION_READ: u16 = 1u16 << 5;
    pub const BIT_SESSION_APPEND: u16 = 1u16 << 6;
    pub const BIT_ARTIFACT_READ: u16 = 1u16 << 7;
    pub const BIT_DELEGATE: u16 = 1u16 << 8;

    pub open spec fn empty_spec() -> Self {
        CapFlags {
            fs_read: false,
            fs_write: false,
            process_spawn: false,
            network_connect: false,
            secret_use: false,
            session_read: false,
            session_append: false,
            artifact_read: false,
            delegate: false,
        }
    }

    pub open spec fn all_spec() -> Self {
        CapFlags {
            fs_read: true,
            fs_write: true,
            process_spawn: true,
            network_connect: true,
            secret_use: true,
            session_read: true,
            session_append: true,
            artifact_read: true,
            delegate: true,
        }
    }

    pub const fn empty() -> (res: Self)
        ensures
            res == CapFlags::empty_spec(),
    {
        CapFlags {
            fs_read: false,
            fs_write: false,
            process_spawn: false,
            network_connect: false,
            secret_use: false,
            session_read: false,
            session_append: false,
            artifact_read: false,
            delegate: false,
        }
    }

    pub const fn all() -> (res: Self)
        ensures
            res == CapFlags::all_spec(),
    {
        CapFlags {
            fs_read: true,
            fs_write: true,
            process_spawn: true,
            network_connect: true,
            secret_use: true,
            session_read: true,
            session_append: true,
            artifact_read: true,
            delegate: true,
        }
    }

    pub open spec fn subset_of_spec(self, other: Self) -> bool {
        &&& (self.fs_read ==> other.fs_read)
        &&& (self.fs_write ==> other.fs_write)
        &&& (self.process_spawn ==> other.process_spawn)
        &&& (self.network_connect ==> other.network_connect)
        &&& (self.secret_use ==> other.secret_use)
        &&& (self.session_read ==> other.session_read)
        &&& (self.session_append ==> other.session_append)
        &&& (self.artifact_read ==> other.artifact_read)
        &&& (self.delegate ==> other.delegate)
    }

    pub open spec fn intersect_spec(self, other: Self) -> Self {
        CapFlags {
            fs_read: self.fs_read && other.fs_read,
            fs_write: self.fs_write && other.fs_write,
            process_spawn: self.process_spawn && other.process_spawn,
            network_connect: self.network_connect && other.network_connect,
            secret_use: self.secret_use && other.secret_use,
            session_read: self.session_read && other.session_read,
            session_append: self.session_append && other.session_append,
            artifact_read: self.artifact_read && other.artifact_read,
            delegate: self.delegate && other.delegate,
        }
    }

    pub open spec fn minus_spec(self, strip: Self) -> Self {
        CapFlags {
            fs_read: self.fs_read && !strip.fs_read,
            fs_write: self.fs_write && !strip.fs_write,
            process_spawn: self.process_spawn && !strip.process_spawn,
            network_connect: self.network_connect && !strip.network_connect,
            secret_use: self.secret_use && !strip.secret_use,
            session_read: self.session_read && !strip.session_read,
            session_append: self.session_append && !strip.session_append,
            artifact_read: self.artifact_read && !strip.artifact_read,
            delegate: self.delegate && !strip.delegate,
        }
    }

    pub fn subset_of(&self, other: &Self) -> (res: bool)
        ensures
            res == self.subset_of_spec(*other),
    {
        (!self.fs_read || other.fs_read)
            && (!self.fs_write || other.fs_write)
            && (!self.process_spawn || other.process_spawn)
            && (!self.network_connect || other.network_connect)
            && (!self.secret_use || other.secret_use)
            && (!self.session_read || other.session_read)
            && (!self.session_append || other.session_append)
            && (!self.artifact_read || other.artifact_read)
            && (!self.delegate || other.delegate)
    }

    pub fn intersect(&self, other: &Self) -> (res: Self)
        ensures
            res == self.intersect_spec(*other),
    {
        CapFlags {
            fs_read: self.fs_read && other.fs_read,
            fs_write: self.fs_write && other.fs_write,
            process_spawn: self.process_spawn && other.process_spawn,
            network_connect: self.network_connect && other.network_connect,
            secret_use: self.secret_use && other.secret_use,
            session_read: self.session_read && other.session_read,
            session_append: self.session_append && other.session_append,
            artifact_read: self.artifact_read && other.artifact_read,
            delegate: self.delegate && other.delegate,
        }
    }

    pub fn minus(&self, strip: &Self) -> (res: Self)
        ensures
            res == self.minus_spec(*strip),
            res.subset_of_spec(*self),
    {
        CapFlags {
            fs_read: self.fs_read && !strip.fs_read,
            fs_write: self.fs_write && !strip.fs_write,
            process_spawn: self.process_spawn && !strip.process_spawn,
            network_connect: self.network_connect && !strip.network_connect,
            secret_use: self.secret_use && !strip.secret_use,
            session_read: self.session_read && !strip.session_read,
            session_append: self.session_append && !strip.session_append,
            artifact_read: self.artifact_read && !strip.artifact_read,
            delegate: self.delegate && !strip.delegate,
        }
    }

    /// Encodes the 9 capability flags into a compact `u16` bitmask.
    pub fn to_bitmask(&self) -> (res: u16) {
        let mut mask: u16 = 0;
        if self.fs_read { mask = mask | Self::BIT_FS_READ; }
        if self.fs_write { mask = mask | Self::BIT_FS_WRITE; }
        if self.process_spawn { mask = mask | Self::BIT_PROCESS_SPAWN; }
        if self.network_connect { mask = mask | Self::BIT_NETWORK_CONNECT; }
        if self.secret_use { mask = mask | Self::BIT_SECRET_USE; }
        if self.session_read { mask = mask | Self::BIT_SESSION_READ; }
        if self.session_append { mask = mask | Self::BIT_SESSION_APPEND; }
        if self.artifact_read { mask = mask | Self::BIT_ARTIFACT_READ; }
        if self.delegate { mask = mask | Self::BIT_DELEGATE; }
        mask
    }

    /// Decodes a compact `u16` bitmask into `CapFlags`.
    pub fn from_bitmask(mask: u16) -> (res: Self) {
        CapFlags {
            fs_read: (mask & Self::BIT_FS_READ) != 0,
            fs_write: (mask & Self::BIT_FS_WRITE) != 0,
            process_spawn: (mask & Self::BIT_PROCESS_SPAWN) != 0,
            network_connect: (mask & Self::BIT_NETWORK_CONNECT) != 0,
            secret_use: (mask & Self::BIT_SECRET_USE) != 0,
            session_read: (mask & Self::BIT_SESSION_READ) != 0,
            session_append: (mask & Self::BIT_SESSION_APPEND) != 0,
            artifact_read: (mask & Self::BIT_ARTIFACT_READ) != 0,
            delegate: (mask & Self::BIT_DELEGATE) != 0,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for CapFlags {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for CapFlags {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.fs_read == other.fs_read
            && self.fs_write == other.fs_write
            && self.process_spawn == other.process_spawn
            && self.network_connect == other.network_connect
            && self.secret_use == other.secret_use
            && self.session_read == other.session_read
            && self.session_append == other.session_append
            && self.artifact_read == other.artifact_read
            && self.delegate == other.delegate
    }
}

impl Eq for CapFlags {}

/// Scoped resource containment lattice (`Empty ⊆ Single(id) ⊆ Any`).
///
/// Forms an exact meet-semilattice under `intersect` and `subset_of`:
/// `x ⊆ (a ∩ b) <==> (x ⊆ a && x ⊆ b)`.
#[derive(Debug, Clone, Copy)]
pub enum ResourceScope {
    /// Bottom (`⊥`): denies all resource access (default-deny).
    Empty,
    /// Exact resolved resource scope ID (directory root, endpoint, secret handle scope, etc.).
    Single(u64),
    /// Top (`⊤`): no additional restriction added by this authority layer.
    Any,
}

impl ResourceScope {
    pub open spec fn subset_of_spec(self, other: Self) -> bool {
        match (self, other) {
            (ResourceScope::Empty, _) => true,
            (_, ResourceScope::Any) => true,
            (ResourceScope::Single(a), ResourceScope::Single(b)) => a == b,
            _ => false,
        }
    }

    pub open spec fn intersect_spec(self, other: Self) -> Self {
        match (self, other) {
            (ResourceScope::Empty, _) | (_, ResourceScope::Empty) => ResourceScope::Empty,
            (ResourceScope::Any, x) | (x, ResourceScope::Any) => x,
            (ResourceScope::Single(a), ResourceScope::Single(b)) => {
                if a == b {
                    ResourceScope::Single(a)
                } else {
                    ResourceScope::Empty
                }
            },
        }
    }

    pub fn subset_of(&self, other: &Self) -> (res: bool)
        ensures
            res == self.subset_of_spec(*other),
    {
        match (*self, *other) {
            (ResourceScope::Empty, _) => true,
            (_, ResourceScope::Any) => true,
            (ResourceScope::Single(a), ResourceScope::Single(b)) => a == b,
            _ => false,
        }
    }

    pub fn intersect(&self, other: &Self) -> (res: Self)
        ensures
            res == self.intersect_spec(*other),
    {
        match (*self, *other) {
            (ResourceScope::Empty, _) | (_, ResourceScope::Empty) => ResourceScope::Empty,
            (ResourceScope::Any, x) | (x, ResourceScope::Any) => x,
            (ResourceScope::Single(a), ResourceScope::Single(b)) => {
                if a == b {
                    ResourceScope::Single(a)
                } else {
                    ResourceScope::Empty
                }
            },
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ResourceScope {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ResourceScope {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (*self, *other) {
            (ResourceScope::Empty, ResourceScope::Empty) => true,
            (ResourceScope::Any, ResourceScope::Any) => true,
            (ResourceScope::Single(a), ResourceScope::Single(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for ResourceScope {}

/// Resource-scoped capability authority set combining the 9 capability flags with
/// `resource_scope` (FS/network/process/session/artifact scope ID) and `secret_scope`.
#[derive(Debug, Clone, Copy)]
pub struct CapabilitySet {
    pub flags: CapFlags,
    pub resource_scope: ResourceScope,
    pub secret_scope: ResourceScope,
}

impl CapabilitySet {
    pub open spec fn empty_set_spec() -> Self {
        CapabilitySet {
            flags: CapFlags::empty_spec(),
            resource_scope: ResourceScope::Empty,
            secret_scope: ResourceScope::Empty,
        }
    }

    /// Bottom (`⊥`): zero permissions, empty scopes (default-deny).
    pub const fn empty() -> (res: Self)
        ensures
            res == CapabilitySet::empty_set_spec(),
    {
        CapabilitySet {
            flags: CapFlags::empty(),
            resource_scope: ResourceScope::Empty,
            secret_scope: ResourceScope::Empty,
        }
    }

    /// Top (`⊤`): unbounded pass-through layer (used only when an outer layer adds no restriction).
    pub const fn unbounded() -> (res: Self)
        ensures
            res == (CapabilitySet {
                flags: CapFlags::all_spec(),
                resource_scope: ResourceScope::Any,
                secret_scope: ResourceScope::Any,
            }),
    {
        CapabilitySet {
            flags: CapFlags::all(),
            resource_scope: ResourceScope::Any,
            secret_scope: ResourceScope::Any,
        }
    }

    pub open spec fn subset_of_spec(self, other: Self) -> bool {
        &&& self.flags.subset_of_spec(other.flags)
        &&& self.resource_scope.subset_of_spec(other.resource_scope)
        &&& self.secret_scope.subset_of_spec(other.secret_scope)
    }

    pub open spec fn strict_subset_of_spec(self, other: Self) -> bool {
        self.subset_of_spec(other) && self != other
    }

    pub open spec fn intersect_spec(self, other: Self) -> Self {
        CapabilitySet {
            flags: self.flags.intersect_spec(other.flags),
            resource_scope: self.resource_scope.intersect_spec(other.resource_scope),
            secret_scope: self.secret_scope.intersect_spec(other.secret_scope),
        }
    }

    pub fn subset_of(&self, other: &Self) -> (res: bool)
        ensures
            res == self.subset_of_spec(*other),
    {
        self.flags.subset_of(&other.flags)
            && self.resource_scope.subset_of(&other.resource_scope)
            && self.secret_scope.subset_of(&other.secret_scope)
    }

    pub fn strict_subset_of(&self, other: &Self) -> (res: bool)
        ensures
            res == self.strict_subset_of_spec(*other),
    {
        self.subset_of(other) && (*self != *other)
    }

    pub fn intersect(&self, other: &Self) -> (res: Self)
        ensures
            res == self.intersect_spec(*other),
            res.subset_of_spec(*self),
            res.subset_of_spec(*other),
    {
        CapabilitySet {
            flags: self.flags.intersect(&other.flags),
            resource_scope: self.resource_scope.intersect(&other.resource_scope),
            secret_scope: self.secret_scope.intersect(&other.secret_scope),
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for CapabilitySet {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for CapabilitySet {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.flags == other.flags
            && self.resource_scope == other.resource_scope
            && self.secret_scope == other.secret_scope
    }
}

impl Eq for CapabilitySet {}

/// The six authority scopes intersected by RFC-0001 §3.2 / §4.3:
/// `G_effective = G_admin ∩ G_user ∩ G_module ∩ G_session ∩ G_parent ∩ G_invocation`.
#[derive(Debug, Clone, Copy)]
pub struct AuthorityLayers {
    pub admin: CapabilitySet,
    pub user: CapabilitySet,
    pub module: CapabilitySet,
    pub session: CapabilitySet,
    pub parent: CapabilitySet,
    pub invocation: CapabilitySet,
}

impl AuthorityLayers {
    pub open spec fn effective_spec(&self) -> CapabilitySet {
        self.admin
            .intersect_spec(self.user)
            .intersect_spec(self.module)
            .intersect_spec(self.session)
            .intersect_spec(self.parent)
            .intersect_spec(self.invocation)
    }

    /// Computes exact effective authority `G_effective`.
    pub fn effective(&self) -> (res: CapabilitySet)
        ensures
            res == self.effective_spec(),
            res.subset_of_spec(self.admin),
            res.subset_of_spec(self.user),
            res.subset_of_spec(self.module),
            res.subset_of_spec(self.session),
            res.subset_of_spec(self.parent),
            res.subset_of_spec(self.invocation),
    {
        let g1 = self.admin.intersect(&self.user);
        let g2 = g1.intersect(&self.module);
        let g3 = g2.intersect(&self.session);
        let g4 = g3.intersect(&self.parent);
        g4.intersect(&self.invocation)
    }
}

/// Default-deny capability admission: admitted iff `requested ⊆ G_effective`.
pub fn admit_capability(
    layers: &AuthorityLayers,
    requested: &CapabilitySet,
) -> (res: Result<CapabilitySet, KernelError>)
    ensures
        res.is_ok() <==> requested.subset_of_spec(layers.effective_spec()),
        res.is_ok() ==> res == Ok::<CapabilitySet, KernelError>(*requested),
        res.is_err() ==> res == Err::<CapabilitySet, KernelError>(KernelError::CapabilityDenied),
{
    let eff = layers.effective();
    if requested.subset_of(&eff) {
        Ok(*requested)
    } else {
        Err(KernelError::CapabilityDenied)
    }
}

/// Delegation non-amplification (`G_child ⊆ G_parent`):
/// - Rejects if parent lacks `Delegate` permission (`Err(DelegationDenied)`).
/// - Rejects if child requests any capability or scope broader than parent (`Err(AuthorityAmplification)`).
pub fn delegate_capabilities(
    parent: &CapabilitySet,
    requested_child: &CapabilitySet,
) -> (res: Result<CapabilitySet, KernelError>)
    ensures
        !parent.flags.delegate ==> res == Err::<CapabilitySet, KernelError>(KernelError::DelegationDenied),
        (parent.flags.delegate && !requested_child.subset_of_spec(*parent)) ==>
            res == Err::<CapabilitySet, KernelError>(KernelError::AuthorityAmplification),
        (parent.flags.delegate && requested_child.subset_of_spec(*parent)) ==> (
            res == Ok::<CapabilitySet, KernelError>(*requested_child)
            && res.unwrap().subset_of_spec(*parent)
        ),
{
    if !parent.flags.delegate {
        return Err(KernelError::DelegationDenied);
    }
    if !requested_child.subset_of(parent) {
        return Err(KernelError::AuthorityAmplification);
    }
    Ok(*requested_child)
}

/// Strict attenuation helper (`G_child ⊂ G_parent`):
/// Removes `strip_flags` from `parent` (requiring `parent.flags.delegate`) and proves strict
/// subset containment whenever at least one stripped flag was held by `parent`.
pub fn delegate_strict_attenuate(
    parent: &CapabilitySet,
    strip_flags: &CapFlags,
) -> (res: Result<CapabilitySet, KernelError>)
    ensures
        !parent.flags.delegate ==> res == Err::<CapabilitySet, KernelError>(KernelError::DelegationDenied),
        res.is_ok() ==> res.unwrap().strict_subset_of_spec(*parent),
{
    if !parent.flags.delegate {
        return Err(KernelError::DelegationDenied);
    }
    let child = CapabilitySet {
        flags: parent.flags.minus(strip_flags),
        resource_scope: parent.resource_scope,
        secret_scope: parent.secret_scope,
    };
    if child.strict_subset_of(parent) {
        Ok(child)
    } else {
        Err(KernelError::AuthorityAmplification)
    }
}

// ---------------------------------------------------------------------------
// Policy Precedence: Hard Denials > Capability Check > RestrictedFolder > Yolo
// ---------------------------------------------------------------------------

/// Operator-selected approval UX mode.
#[derive(Debug, Clone, Copy)]
pub enum ApprovalMode {
    Default,
    PromptAll,
    /// Auto-approves ordinary prompts, but NEVER bypasses hard denials or `RestrictedFolder`!
    Yolo,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ApprovalMode {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ApprovalMode {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (ApprovalMode::Default, ApprovalMode::Default) => true,
            (ApprovalMode::PromptAll, ApprovalMode::PromptAll) => true,
            (ApprovalMode::Yolo, ApprovalMode::Yolo) => true,
            _ => false,
        }
    }
}

impl Eq for ApprovalMode {}

/// Classification of an authoritative policy denial.
#[derive(Debug, Clone, Copy)]
pub enum DenyReason {
    ToolDeny,
    UserDeny,
    CapabilityDenied,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for DenyReason {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for DenyReason {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (DenyReason::ToolDeny, DenyReason::ToolDeny) => true,
            (DenyReason::UserDeny, DenyReason::UserDeny) => true,
            (DenyReason::CapabilityDenied, DenyReason::CapabilityDenied) => true,
            _ => false,
        }
    }
}

impl Eq for DenyReason {}

/// Result of `evaluate_policy`.
#[derive(Debug, Clone, Copy)]
pub enum PolicyDecision {
    Allow,
    Deny { reason: DenyReason },
    /// Requires interactive operator approval on the trusted approval UI channel.
    Prompt { cacheable: bool, extension_answerable: bool },
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for PolicyDecision {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for PolicyDecision {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (PolicyDecision::Allow, PolicyDecision::Allow) => true,
            (PolicyDecision::Deny { reason: a }, PolicyDecision::Deny { reason: b }) => a == b,
            (
                PolicyDecision::Prompt { cacheable: c1, extension_answerable: e1 },
                PolicyDecision::Prompt { cacheable: c2, extension_answerable: e2 },
            ) => c1 == c2 && e1 == e2,
            _ => false,
        }
    }
}

impl Eq for PolicyDecision {}

/// Inputs to policy evaluation.
#[derive(Debug, Clone, Copy)]
pub struct PolicyEvalInput {
    pub layers: AuthorityLayers,
    pub requested: CapabilitySet,
    pub tool_deny: bool,
    pub user_deny: bool,
    pub restricted_folder: bool,
    pub requires_prompt: bool,
    pub approval_mode: ApprovalMode,
}

/// Evaluates policy precedence:
/// 1. Hard denials (`ToolDeny`, `UserDeny`) ALWAYS precede `RestrictedFolder` and `Yolo`.
/// 2. Default-deny capability check (`requested ⊆ G_effective`) precedes `RestrictedFolder` and `Allow`.
/// 3. `RestrictedFolder` ALWAYS produces `Prompt { cacheable: false, extension_answerable: false }`
///    (even under `ApprovalMode::Yolo`!).
/// 4. Prompts NEVER allow `extension_answerable == true`.
pub fn evaluate_policy(input: &PolicyEvalInput) -> (res: PolicyDecision)
    ensures
        input.tool_deny ==> res == (PolicyDecision::Deny { reason: DenyReason::ToolDeny }),
        (!input.tool_deny && input.user_deny) ==>
            res == (PolicyDecision::Deny { reason: DenyReason::UserDeny }),
        (!input.tool_deny && !input.user_deny && !input.requested.subset_of_spec(input.layers.effective_spec())) ==>
            res == (PolicyDecision::Deny { reason: DenyReason::CapabilityDenied }),
        (!input.tool_deny && !input.user_deny && input.requested.subset_of_spec(input.layers.effective_spec())
            && input.restricted_folder) ==>
            res == (PolicyDecision::Prompt { cacheable: false, extension_answerable: false }),
        res == PolicyDecision::Allow ==> (
            !input.tool_deny
            && !input.user_deny
            && !input.restricted_folder
            && input.requested.subset_of_spec(input.layers.effective_spec())
        ),
        forall|c: bool, e: bool|
            res == (PolicyDecision::Prompt { cacheable: c, extension_answerable: e }) ==> !e,
{
    if input.tool_deny {
        return PolicyDecision::Deny {
            reason: DenyReason::ToolDeny,
        };
    }
    if input.user_deny {
        return PolicyDecision::Deny {
            reason: DenyReason::UserDeny,
        };
    }
    let eff = input.layers.effective();
    if !input.requested.subset_of(&eff) {
        return PolicyDecision::Deny {
            reason: DenyReason::CapabilityDenied,
        };
    }
    if input.restricted_folder {
        return PolicyDecision::Prompt {
            cacheable: false,
            extension_answerable: false,
        };
    }
    if input.approval_mode == ApprovalMode::Yolo {
        return PolicyDecision::Allow;
    }
    if input.approval_mode == ApprovalMode::PromptAll || input.requires_prompt {
        return PolicyDecision::Prompt {
            cacheable: true,
            extension_answerable: false,
        };
    }
    PolicyDecision::Allow
}

// ---------------------------------------------------------------------------
// TOCTOU-Free ApprovalBinding & Broker Dispatch-Time Revalidation
// ---------------------------------------------------------------------------

/// Origin channel attempting to mint a user approval (RFC-0001 §4.4 Slot 6 / R16).
#[derive(Debug, Clone, Copy)]
pub enum ApprovalChannel {
    /// Dedicated trusted approval UI channel controlled by the host.
    TrustedApprovalUi,
    /// Ordinary frontend plugin/extension (prohibited from forging approvals).
    FrontendExtension,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ApprovalChannel {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ApprovalChannel {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (ApprovalChannel::TrustedApprovalUi, ApprovalChannel::TrustedApprovalUi) => true,
            (ApprovalChannel::FrontendExtension, ApprovalChannel::FrontendExtension) => true,
            _ => false,
        }
    }
}

impl Eq for ApprovalChannel {}

/// Full 10-field context bound into a TOCTOU-free authorization approval (RFC-0001 §4.3).
#[derive(Debug, Clone, Copy)]
pub struct ApprovalContext {
    pub module_digest_id: Digest256,
    pub tool_id: ToolId,
    pub finalized_op_digest: Digest256,
    pub resolved_resource_id: ResourceId,
    pub invocation_id: InvocationId,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Cryptographically/structurally bound authorization token minted exclusively by `TrustedApprovalUi`.
///
/// Revalidated at both post-middleware preparation and broker pre-I/O dispatch boundary:
/// ANY change to ANY of the 10 bound fields (including arg mutation changing `finalized_op_digest`
/// or stale `lease_epoch`) returns `Err(KernelError::ApprovalInvalidated)`.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalBinding {
    pub module_digest_id: Digest256,
    pub tool_id: ToolId,
    pub finalized_op_digest: Digest256,
    pub resolved_resource_id: ResourceId,
    pub invocation_id: InvocationId,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

impl ApprovalBinding {
    pub open spec fn matches_context_spec(&self, ctx: &ApprovalContext) -> bool {
        &&& self.module_digest_id == ctx.module_digest_id
        &&& self.tool_id == ctx.tool_id
        &&& self.finalized_op_digest == ctx.finalized_op_digest
        &&& self.resolved_resource_id == ctx.resolved_resource_id
        &&& self.invocation_id == ctx.invocation_id
        &&& self.session_id == ctx.session_id
        &&& self.branch_id == ctx.branch_id
        &&& self.lease_epoch == ctx.lease_epoch
        &&& self.policy_epoch == ctx.policy_epoch
        &&& self.capability_epoch == ctx.capability_epoch
    }

    /// Mints a bound approval exclusively from the trusted approval UI channel.
    pub fn mint(
        channel: ApprovalChannel,
        ctx: ApprovalContext,
    ) -> (res: Result<Self, KernelError>)
        ensures
            channel == ApprovalChannel::FrontendExtension ==>
                res == Err::<Self, KernelError>(KernelError::UntrustedApprovalChannel),
            channel == ApprovalChannel::TrustedApprovalUi ==> (
                res.is_ok()
                && res.unwrap().matches_context_spec(&ctx)
            ),
    {
        if channel != ApprovalChannel::TrustedApprovalUi {
            return Err(KernelError::UntrustedApprovalChannel);
        }
        Ok(ApprovalBinding {
            module_digest_id: ctx.module_digest_id,
            tool_id: ctx.tool_id,
            finalized_op_digest: ctx.finalized_op_digest,
            resolved_resource_id: ctx.resolved_resource_id,
            invocation_id: ctx.invocation_id,
            session_id: ctx.session_id,
            branch_id: ctx.branch_id,
            lease_epoch: ctx.lease_epoch,
            policy_epoch: ctx.policy_epoch,
            capability_epoch: ctx.capability_epoch,
        })
    }

    /// Revalidates this approval against live runtime/broker state (`current`).
    ///
    /// Returns `Err(KernelError::ApprovalInvalidated)` upon ANY single-field mismatch.
    pub fn revalidate(&self, current: &ApprovalContext) -> (res: Result<(), KernelError>)
        ensures
            res.is_ok() <==> self.matches_context_spec(current),
            res.is_err() ==> res == Err::<(), KernelError>(KernelError::ApprovalInvalidated),
    {
        if self.module_digest_id == current.module_digest_id
            && self.tool_id == current.tool_id
            && self.finalized_op_digest == current.finalized_op_digest
            && self.resolved_resource_id == current.resolved_resource_id
            && self.invocation_id == current.invocation_id
            && self.session_id == current.session_id
            && self.branch_id == current.branch_id
            && self.lease_epoch == current.lease_epoch
            && self.policy_epoch == current.policy_epoch
            && self.capability_epoch == current.capability_epoch
        {
            Ok(())
        } else {
            Err(KernelError::ApprovalInvalidated)
        }
    }
}

// ---------------------------------------------------------------------------
// Public Event Projection (Zero Secret Fields / Zero Unauthorized Handles)
// ---------------------------------------------------------------------------

/// Event classification safe for public event streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicEventKind {
    TurnStarted,
    ToolProposed,
    ToolAuthorized,
    ToolDenied,
    ToolCompleted,
    ToolFailed,
    ToolOutcomeUnknown,
    TurnCompleted,
}

/// Internal runtime event that may reference raw secret material or a brokered secret handle.
#[derive(Debug, Clone, Copy)]
pub struct InternalEvent {
    pub session_id: SessionId,
    pub turn_id: TurnId,
    pub effect_id: EffectId,
    pub kind: PublicEventKind,
    pub public_payload_digest: Digest256,
    /// Indicates whether internal diagnostic buffers carried raw secret bytes (stripped on projection).
    pub raw_secret_material_present: bool,
    /// Optional opaque broker secret handle associated with this effect.
    pub secret_handle: Option<SecretHandleId>,
}

/// Projected public event exposed to observers/frontends.
///
/// Every field is an ID, a digest, a flag or the event kind, so there is no field for raw secret
/// bytes. That is a property of the type, checked by review. `secret_handle` is exposed ONLY if
/// the viewer holds explicit `SecretUse` authority for that exact handle's scope.
#[derive(Debug, Clone, Copy)]
pub struct PublicEvent {
    pub session_id: SessionId,
    pub turn_id: TurnId,
    pub effect_id: EffectId,
    pub kind: PublicEventKind,
    pub public_payload_digest: Digest256,
    pub secret_redacted: bool,
    pub authorized_secret_handle: Option<SecretHandleId>,
}

impl PublicEvent {
    /// Spec invariant: any exposed secret handle is strictly authorized by `viewer_caps`.
    pub open spec fn secret_handles_authorized_for(&self, viewer_caps: CapabilitySet) -> bool {
        match self.authorized_secret_handle {
            None => true,
            Some(h) => {
                viewer_caps.flags.secret_use
                    && ResourceScope::Single(h.0).subset_of_spec(viewer_caps.secret_scope)
            },
        }
    }
}

/// Spec: a viewer holding `viewer_caps` may see `handle`.
pub open spec fn secret_handle_visible_spec(handle: SecretHandleId, viewer_caps: CapabilitySet) -> bool {
    viewer_caps.flags.secret_use
        && ResourceScope::Single(handle.0).subset_of_spec(viewer_caps.secret_scope)
}

/// Spec: the exact public event that a viewer holding `viewer_caps` receives.
pub open spec fn project_public_event_spec(
    internal: InternalEvent,
    viewer_caps: CapabilitySet,
) -> PublicEvent {
    let authorized_secret_handle = match internal.secret_handle {
        None => None,
        Some(handle) => {
            if secret_handle_visible_spec(handle, viewer_caps) {
                Some(handle)
            } else {
                None
            }
        },
    };
    PublicEvent {
        session_id: internal.session_id,
        turn_id: internal.turn_id,
        effect_id: internal.effect_id,
        kind: internal.kind,
        public_payload_digest: internal.public_payload_digest,
        secret_redacted: internal.raw_secret_material_present
            || (internal.secret_handle.is_some() && authorized_secret_handle.is_none()),
        authorized_secret_handle,
    }
}

/// Projects an `InternalEvent` into a `PublicEvent` for a viewer holding `viewer_caps`.
///
/// Guarantees:
/// 1. The result is exactly `project_public_event_spec`, so the only traces of secrets in it are
///    an authorized handle and the `secret_redacted` flag.
/// 2. Any unauthorized secret handle is stripped (`res.secret_handles_authorized_for(*viewer_caps)`),
///    and its value does not influence the event
///    (`proof::authority::lemma_public_event_hides_unauthorized_handle`).
pub fn project_public_event(
    internal: &InternalEvent,
    viewer_caps: &CapabilitySet,
) -> (res: PublicEvent)
    ensures
        res == project_public_event_spec(*internal, *viewer_caps),
        res.secret_handles_authorized_for(*viewer_caps),
        res.session_id == internal.session_id,
        res.turn_id == internal.turn_id,
        res.effect_id == internal.effect_id,
        res.public_payload_digest == internal.public_payload_digest,
        (!viewer_caps.flags.secret_use ==> res.authorized_secret_handle.is_none()),
{
    let (authorized_secret_handle, handle_stripped) = match internal.secret_handle {
        None => (None, false),
        Some(h) => {
            if viewer_caps.flags.secret_use
                && ResourceScope::Single(h.0).subset_of(&viewer_caps.secret_scope)
            {
                (Some(h), false)
            } else {
                (None, true)
            }
        },
    };
    PublicEvent {
        session_id: internal.session_id,
        turn_id: internal.turn_id,
        effect_id: internal.effect_id,
        kind: internal.kind,
        public_payload_digest: internal.public_payload_digest,
        secret_redacted: internal.raw_secret_material_present || handle_stripped,
        authorized_secret_handle,
    }
}

/// Projects an `InternalEvent` for an unprivileged public observer (zero capabilities).
///
/// Provably strips ALL secret handles unconditionally.
pub fn project_unprivileged_public_event(internal: &InternalEvent) -> (res: PublicEvent)
    ensures
        res == project_public_event_spec(*internal, CapabilitySet::empty_set_spec()),
        res.authorized_secret_handle.is_none(),
{
    let empty_caps = CapabilitySet::empty();
    project_public_event(internal, &empty_caps)
}

} // verus!
