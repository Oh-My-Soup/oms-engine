//! Runtime-remembered session approval memory (`S` / `ApprovedForScope`, `[P1-03]`).
//!
//! # Security Invariants (`R13`, `R16`, `CS-34`, `CS-37`)
//! - Strictly scoped to `(session_id, capability_fingerprint)` plus exact live
//!   `(PolicyEpoch, CapabilityEpoch)` — an epoch bump or different session invalidates cached
//!   approvals automatically.
//! - NEVER bypasses explicit denials (`ToolDeny`, `UserDeny`, `CapabilityDenied`).
//! - NEVER bypasses non-cacheable security floors (`RestrictedFolder`, `ApprovalMode::PromptAll`).
//! - Bounded per-session entry limit ([`MAX_REMEMBERED_SESSION_APPROVALS`], `CS-37`).

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use oms_contracts::{
    ArtifactDigest, CapabilityEpoch, CapabilitySpec, PolicyEpoch, ResourceHandleId, SessionId,
};
use serde_json::json;

use super::session::SessionCoordinator;
use crate::{error::RuntimeError, kernel_bridge::content_digest_from_json};

/// Hard maximum remembered approval fingerprints stored per session (`CS-37`).
pub const MAX_REMEMBERED_SESSION_APPROVALS: usize = 512;

/// Hard maximum byte length of a capability fingerprint key (`CS-37`).
pub const MAX_CAPABILITY_FINGERPRINT_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RememberedEpochStamp {
    policy_epoch: PolicyEpoch,
    capability_epoch: CapabilityEpoch,
}

/// Compute a deterministic SHA-256 hex capability fingerprint binding tool identity, module
/// artifact digest, canonical sorted requested [`CapabilitySpec`]s, and sorted resource handles.
pub fn compute_capability_fingerprint(
    tool_id: &str,
    module_digest: &ArtifactDigest,
    capabilities: &[CapabilitySpec],
    resource_handles: &[ResourceHandleId],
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

    let digest = content_digest_from_json(&json!({
        "tool_id": tool_id,
        "module_digest": module_digest.as_hex(),
        "capabilities": cap_json,
        "handles": handles,
    }));
    digest.as_hex().to_owned()
}

/// Strictly session-scoped, epoch-fenced in-memory store for remembered `"approve for session"`
/// (`S`) decisions.
#[derive(Debug, Default)]
pub struct SessionApprovalMemory {
    entries: Mutex<BTreeMap<SessionId, BTreeMap<String, RememberedEpochStamp>>>,
}

impl SessionApprovalMemory {
    /// Create an empty [`SessionApprovalMemory`].
    pub const fn new() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<SessionId, BTreeMap<String, RememberedEpochStamp>>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record a remembered session approval strictly scoped to `(session_id, capability_fingerprint)`
    /// and fenced to `(policy_epoch, capability_epoch)`.
    ///
    /// Returns `Ok(true)` if newly inserted, `Ok(false)` if an existing entry was refreshed.
    /// Fails closed if the fingerprint is blank/oversized or the session reaches
    /// [`MAX_REMEMBERED_SESSION_APPROVALS`].
    pub fn remember_session_approval(
        &self,
        session_id: SessionId,
        capability_fingerprint: impl Into<String>,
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
        let per_session = guard.entry(session_id).or_default();
        if !per_session.contains_key(trimmed)
            && per_session.len() >= MAX_REMEMBERED_SESSION_APPROVALS
        {
            return Err(RuntimeError::InvalidArgument(format!(
                "remembered session approvals limit ({MAX_REMEMBERED_SESSION_APPROVALS}) exceeded for session {session_id}"
            )));
        }
        let prev = per_session.insert(
            trimmed.to_owned(),
            RememberedEpochStamp {
                policy_epoch,
                capability_epoch,
            },
        );
        Ok(prev.is_none())
    }

    /// Check whether `(session_id, capability_fingerprint)` is currently approved for the exact
    /// live `(policy_epoch, capability_epoch)`.
    ///
    /// NOTE: Callers MUST ONLY invoke this after `oms_kernel::evaluate_policy` returns
    /// `PolicyDecision::Prompt { cacheable: true, .. }`, never bypassing denials or security floors!
    pub fn is_approved_for_session(
        &self,
        session_id: SessionId,
        capability_fingerprint: &str,
        live_policy_epoch: PolicyEpoch,
        live_capability_epoch: CapabilityEpoch,
    ) -> bool {
        let guard = self.lock();
        guard
            .get(&session_id)
            .and_then(|per_session| per_session.get(capability_fingerprint))
            .is_some_and(|stamp| {
                stamp.policy_epoch == live_policy_epoch
                    && stamp.capability_epoch == live_capability_epoch
            })
    }

    /// Forget every remembered approval for `session_id`, returning the count cleared.
    pub fn forget_all_session_approvals(&self, session_id: SessionId) -> usize {
        self.lock()
            .remove(&session_id)
            .map_or(0, |entries| entries.len())
    }

    /// Forget every remembered approval across all sessions, returning total count cleared.
    pub fn forget_all(&self) -> usize {
        let mut guard = self.lock();
        let total: usize = guard.values().map(BTreeMap::len).sum();
        guard.clear();
        total
    }

    /// Number of remembered approvals currently stored for `session_id`.
    pub fn count_for_session(&self, session_id: SessionId) -> usize {
        self.lock().get(&session_id).map_or(0, BTreeMap::len)
    }
}

impl SessionCoordinator {
    /// Borrow the runtime-remembered [`SessionApprovalMemory`] attached to this coordinator.
    pub fn session_approval_memory(&self) -> &SessionApprovalMemory {
        &self.session_approvals
    }

    /// Remember an approval for `capability_fingerprint` scoped strictly to this session and its
    /// live `(PolicyEpoch, CapabilityEpoch)`.
    pub fn remember_session_approval(
        &self,
        capability_fingerprint: impl Into<String>,
    ) -> Result<bool, RuntimeError> {
        let live = self.epochs.current();
        self.session_approvals.remember_session_approval(
            self.session_id,
            capability_fingerprint,
            live.policy_epoch,
            live.capability_epoch,
        )
    }

    /// Check whether `capability_fingerprint` is remembered for this session under current epochs.
    pub fn is_approved_for_session(&self, capability_fingerprint: &str) -> bool {
        let live = self.epochs.current();
        self.session_approvals.is_approved_for_session(
            self.session_id,
            capability_fingerprint,
            live.policy_epoch,
            live.capability_epoch,
        )
    }

    /// Forget all remembered session approvals for this session.
    pub fn forget_all_session_approvals(&self) -> usize {
        self.session_approvals
            .forget_all_session_approvals(self.session_id)
    }
}
