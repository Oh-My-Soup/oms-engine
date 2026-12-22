//! A persisted grant, and the answer to whether one covers a request.

use oms_contracts::{
    CapabilityEpoch, CapabilityGrant, CapabilitySpec, ExecutionContextScope, ModuleIdentity,
    PolicyEpoch,
};
use serde::{Deserialize, Serialize};

/// Persisted locally-approved grant record stored inside `grants.sqlite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostGrantRecord {
    pub grant_id: String,
    pub identity: ModuleIdentity,
    pub execution_context_scope: ExecutionContextScope,
    pub capabilities: Vec<CapabilitySpec>,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
    pub approved_at_unix_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_unix_secs: Option<u64>,
}

impl HostGrantRecord {
    /// Convert this persisted host grant record into an `oms-contracts` [`CapabilityGrant`].
    pub fn to_capability_grant(&self) -> CapabilityGrant {
        CapabilityGrant {
            grant_id: self.grant_id.clone(),
            identity: self.identity.clone(),
            context_scope: self.execution_context_scope.clone(),
            capabilities: self.capabilities.clone(),
            policy_epoch: self.policy_epoch,
            capability_epoch: self.capability_epoch,
            expires_at_unix_ms: self.expires_at_unix_ms,
            revocable: true,
        }
    }
}

/// Result of [`HostGrantStore::is_authorized`].
///
/// [`HostGrantStore::is_authorized`]: super::HostGrantStore::is_authorized
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[expect(
    clippy::large_enum_variant,
    reason = "public API: callers in other crates match and move the unboxed grant record"
)]
pub enum GrantCheck {
    /// Explicitly authorized for this exact cryptographic identity, execution context,
    /// policy epoch, and requested capability subset.
    Authorized { grant: HostGrantRecord },
    /// Denied under RFC-0001 R21 / B5 (Scenario 14): grants exist for this exact artifact
    /// ONLY in other execution contexts (e.g. `UserGlobal` or another project) and MUST NOT
    /// transfer to `requested_context`.
    CrossContextGrantDenied {
        requested_context: ExecutionContextScope,
        granted_contexts: Vec<ExecutionContextScope>,
    },
    /// Denied because no valid active grant covers this identity, context, policy epoch,
    /// or requested capabilities.
    Denied {
        reason: String,
        missing_capabilities: Vec<CapabilitySpec>,
    },
}

impl GrantCheck {
    /// Returns `true` iff this check explicitly authorized execution.
    pub fn is_authorized(&self) -> bool {
        matches!(self, Self::Authorized { .. })
    }
}
