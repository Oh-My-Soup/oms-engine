//! Runtime-remembered session approval memory (`S` / `ApprovedForScope`).
//!
//! # Security Invariants (`R13`, `R16`, `CS-34`, `CS-37`)
//! - Strictly scoped to `(session_id, branch_id, capability_fingerprint)` plus exact live
//!   `(LeaseEpoch, PolicyEpoch, CapabilityEpoch)` — any branch rewind, lease takeover, or epoch
//!   bump invalidates cached approvals automatically.
//! - NEVER bypasses explicit denials (`ToolDeny`, `UserDeny`, `CapabilityDenied`).
//! - NEVER bypasses non-cacheable security floors (`RestrictedFolder`, `ApprovalMode::PromptAll`,
//!   `High`/`Critical` severity, `SpeculationClass::Effectful`, or `ProcessSpawn` / `SecretUse` /
//!   `Delegate` capabilities).
//! - Insertion is restricted strictly to `pub(super)` inside the coordinator authorization path
//!   after `TrustedApprovalChannel` approval AND post-approval middleware acceptance (`R16`).
//! - Bounded per-(session, branch) entry limit ([`MAX_REMEMBERED_SESSION_APPROVALS`], `CS-37`).

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use oms_contracts::{
    ApprovalSeverity, ArtifactDigest, BranchId, CapabilityEpoch, CapabilitySpec, LeaseEpoch,
    PolicyEpoch, ResourceHandleId, SchedulingClass, SessionId, SpeculationClass,
};
use serde_json::{Value, json};

use super::{
    approval::{ResolvedCall, prompt_severity},
    session::SessionCoordinator,
};
use crate::{
    error::RuntimeError,
    kernel_bridge::{canonical_op_content_digest, content_digest_from_json},
    tool_host::RegisteredTool,
};

/// Hard maximum remembered approval fingerprints stored per `(session_id, branch_id)` (`CS-37`).
pub const MAX_REMEMBERED_SESSION_APPROVALS: usize = 512;

/// Hard maximum byte length of a capability fingerprint key (`CS-37`).
pub const MAX_CAPABILITY_FINGERPRINT_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RememberedEpochStamp {
    lease: LeaseEpoch,
    policy: PolicyEpoch,
    capability: CapabilityEpoch,
}

type SessionBranchKey = (SessionId, BranchId);

/// Returns `true` iff a tool call's capability class, scheduling class, speculation class, and
/// severity are eligible for runtime session-scoped approval caching (`S`).
///
/// High-risk capabilities (`ProcessSpawn`, `SecretUse`, `Delegate`), `High`/`Critical` severity
/// calls, `SchedulingClass::Exec`, `SpeculationClass::Effectful`, and mutating
/// (`FsWrite`, `NetworkConnect`, `SessionAppend`, or `SchedulingClass::Write`) tools with default
/// `SpeculationClass::None` are NEVER cached (`R13`/`R16`).
pub(super) fn is_call_cacheable_for_session(
    registered: &RegisteredTool,
    call: &ResolvedCall,
) -> bool {
    if prompt_severity(registered, call) >= ApprovalSeverity::High {
        return false;
    }
    if registered.descriptor.scheduling_class == SchedulingClass::Exec {
        return false;
    }
    if registered.descriptor.speculation_class == SpeculationClass::Effectful {
        return false;
    }
    if call.capabilities.iter().any(|cap| {
        matches!(
            cap,
            CapabilitySpec::ProcessSpawn { .. }
                | CapabilitySpec::SecretUse { .. }
                | CapabilitySpec::Delegate { .. }
        )
    }) {
        return false;
    }
    let has_mutating_effect = registered.descriptor.scheduling_class == SchedulingClass::Write
        || call.capabilities.iter().any(|cap| {
            matches!(
                cap,
                CapabilitySpec::FsWrite { .. }
                    | CapabilitySpec::NetworkConnect { .. }
                    | CapabilitySpec::SessionAppend { .. }
            )
        });
    !(has_mutating_effect && registered.descriptor.speculation_class == SpeculationClass::None)
}

/// Compute a deterministic SHA-256 hex capability fingerprint binding tool identity, module
/// artifact digest, canonical sorted requested [`CapabilitySpec`]s, sorted resource handles,
/// resolved target path, and canonicalized invocation arguments.
pub fn compute_capability_fingerprint(
    tool_id: &str,
    module_digest: &ArtifactDigest,
    capabilities: &[CapabilitySpec],
    resource_handles: &[ResourceHandleId],
    target_path: Option<&str>,
    arguments: &Value,
) -> String {
    let mut cap_json: Vec<String> = capabilities
        .iter()
        .map(|cap| serde_json::to_string(cap).unwrap_or_default())
        .collect();
    cap_json.sort();
    cap_json.dedup();

    let mut handles: Vec<&str> = resource_handles
        .iter()
        .map(ResourceHandleId::as_str)
        .collect();
    handles.sort_unstable();
    handles.dedup();

    let op_digest = canonical_op_content_digest(tool_id, arguments);
    let digest = content_digest_from_json(&json!({
        "tool_id": tool_id,
        "module_digest": module_digest.as_hex(),
        "capabilities": cap_json,
        "handles": handles,
        "target_path": target_path,
        "arguments_digest": op_digest.as_hex(),
    }));
    digest.as_hex().to_owned()
}

/// Strictly `(session_id, branch_id)`-scoped, epoch-fenced in-memory store for remembered
/// `"approve for session"` (`S`) decisions.
#[derive(Debug, Default)]
pub struct SessionApprovalMemory {
    entries: Mutex<BTreeMap<SessionBranchKey, BTreeMap<String, RememberedEpochStamp>>>,
}

impl SessionApprovalMemory {
    /// Create an empty [`SessionApprovalMemory`].
    pub const fn new() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock(
        &self,
    ) -> MutexGuard<'_, BTreeMap<SessionBranchKey, BTreeMap<String, RememberedEpochStamp>>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record a remembered session approval strictly scoped to `(session_id, branch_id,
    /// capability_fingerprint)` and fenced to `(lease_epoch, policy_epoch, capability_epoch)`.
    ///
    /// Restricted to `pub(super)` so approvals can ONLY be recorded by the coordinator after
    /// verified `TrustedApprovalChannel` approval and post-approval middleware acceptance (`R16`).
    pub(super) fn remember_session_approval(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        capability_fingerprint: impl Into<String>,
        lease_epoch: LeaseEpoch,
        policy_epoch: PolicyEpoch,
        capability_epoch: CapabilityEpoch,
    ) -> Result<bool, RuntimeError> {
        let fingerprint = capability_fingerprint.into();
        let trimmed = fingerprint.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_CAPABILITY_FINGERPRINT_LEN {
            return Err(RuntimeError::InvalidArgument(format!(
                "capability_fingerprint must be 1..={MAX_CAPABILITY_FINGERPRINT_LEN} non-blank bytes"
            )));
        }

        let mut guard = self.lock();
        let per_branch = guard.entry((session_id, branch_id)).or_default();
        if !per_branch.contains_key(trimmed) && per_branch.len() >= MAX_REMEMBERED_SESSION_APPROVALS
        {
            return Err(RuntimeError::InvalidArgument(format!(
                "remembered session approvals limit ({MAX_REMEMBERED_SESSION_APPROVALS}) exceeded for session {session_id} branch {branch_id}"
            )));
        }
        let prev = per_branch.insert(
            trimmed.to_owned(),
            RememberedEpochStamp {
                lease: lease_epoch,
                policy: policy_epoch,
                capability: capability_epoch,
            },
        );
        Ok(prev.is_none())
    }

    /// Check whether `(session_id, branch_id, capability_fingerprint)` is currently approved for
    /// the exact live `(lease_epoch, policy_epoch, capability_epoch)`.
    ///
    /// Callers MUST ONLY invoke this after `oms_kernel::evaluate_policy` returns
    /// `PolicyDecision::Prompt { cacheable: true, .. }` under a mode other than `PromptAll`,
    /// never bypassing denials or security floors.
    pub fn is_approved_for_session(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        capability_fingerprint: &str,
        live_lease_epoch: LeaseEpoch,
        live_policy_epoch: PolicyEpoch,
        live_capability_epoch: CapabilityEpoch,
    ) -> bool {
        let guard = self.lock();
        guard
            .get(&(session_id, branch_id))
            .and_then(|per_branch| per_branch.get(capability_fingerprint))
            .is_some_and(|stamp| {
                stamp.lease == live_lease_epoch
                    && stamp.policy == live_policy_epoch
                    && stamp.capability == live_capability_epoch
            })
    }

    /// Forget every remembered approval for `(session_id, branch_id)`, returning the count cleared.
    pub fn forget_branch_approvals(&self, session_id: SessionId, branch_id: BranchId) -> usize {
        self.lock()
            .remove(&(session_id, branch_id))
            .map_or(0, |entries| entries.len())
    }

    /// Forget every remembered approval across all branches of `session_id`, returning the count
    /// cleared.
    pub fn forget_all_session_approvals(&self, session_id: SessionId) -> usize {
        let mut guard = self.lock();
        let keys: Vec<SessionBranchKey> = guard
            .keys()
            .copied()
            .filter(|(sid, _)| *sid == session_id)
            .collect();
        let mut total = 0usize;
        for key in keys {
            if let Some(removed) = guard.remove(&key) {
                total = total.saturating_add(removed.len());
            }
        }
        total
    }

    /// Forget every remembered approval across all sessions, returning total count cleared.
    pub fn forget_all(&self) -> usize {
        let mut guard = self.lock();
        let total: usize = guard.values().map(BTreeMap::len).sum();
        guard.clear();
        total
    }

    /// Number of remembered approvals currently stored for `(session_id, branch_id)`.
    pub fn count_for_session_branch(&self, session_id: SessionId, branch_id: BranchId) -> usize {
        self.lock()
            .get(&(session_id, branch_id))
            .map_or(0, BTreeMap::len)
    }
}

impl SessionCoordinator {
    /// Check whether `capability_fingerprint` is remembered for this `(session_id, branch_id)`
    /// under the current live `(lease_epoch, policy_epoch, capability_epoch)`.
    pub fn is_approved_for_session(&self, capability_fingerprint: &str) -> bool {
        let live = self.epochs.current();
        if live.lease_epoch != self.writer_lease_epoch {
            return false;
        }
        self.session_approvals.is_approved_for_session(
            self.session_id,
            self.branch_id,
            capability_fingerprint,
            live.lease_epoch,
            live.policy_epoch,
            live.capability_epoch,
        )
    }

    /// Count remembered session approvals currently held for this `(session_id, branch_id)`.
    pub fn remembered_session_approval_count(&self) -> usize {
        self.session_approvals
            .count_for_session_branch(self.session_id, self.branch_id)
    }

    /// Forget all remembered session approvals across this session.
    pub fn forget_all_session_approvals(&mut self) -> usize {
        self.session_approvals
            .forget_all_session_approvals(self.session_id)
    }
}
