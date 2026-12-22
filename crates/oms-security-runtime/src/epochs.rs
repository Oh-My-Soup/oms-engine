//! Shared live epoch fencing state for dispatch-time broker revalidation
//! (RFC-0001 §4.3, R13, B3, Scenario 10).
//!
//! All security brokers (filesystem, HTTP credential, etc.) validate request
//! `(lease_epoch, policy_epoch, capability_epoch)` tuples against a shared
//! [`LiveEpochFence`] **prior** to issuing any OS or network I/O.

use std::sync::{Arc, RwLock};

use oms_contracts::{CapabilityEpoch, LeaseEpoch, PolicyEpoch};
use oms_sdk::{EpochProvider, EpochSnapshot, SdkError};
use serde::{Deserialize, Serialize};

/// Snapshot of the three live monotonic fencing epochs enforced at broker boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveEpochs {
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

impl LiveEpochs {
    /// Construct a [`LiveEpochs`] snapshot from explicit epoch values.
    pub const fn new(
        lease_epoch: LeaseEpoch,
        policy_epoch: PolicyEpoch,
        capability_epoch: CapabilityEpoch,
    ) -> Self {
        Self {
            lease_epoch,
            policy_epoch,
            capability_epoch,
        }
    }

    /// Initial non-zero epochs (`lease_epoch: 1`, `policy_epoch: 1`, `capability_epoch: 1`).
    pub const fn initial() -> Self {
        Self {
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }
    }
}

impl Default for LiveEpochs {
    fn default() -> Self {
        Self::initial()
    }
}

/// Thread-safe shared live epoch fence checked by brokers before issuing any external I/O.
///
/// Cheap to clone: clones share the exact same live epoch state so advancing a lease,
/// policy, or capability epoch immediately fences all brokers holding a clone.
///
/// Epochs are strictly monotonic and never regress backward.
#[derive(Debug, Clone)]
pub struct LiveEpochFence {
    inner: Arc<RwLock<LiveEpochs>>,
}

impl LiveEpochFence {
    /// Create a new live epoch fence initialized to `initial`.
    pub fn new(initial: LiveEpochs) -> Self {
        Self {
            inner: Arc::new(RwLock::new(initial)),
        }
    }

    /// Create a new live epoch fence initialized to [`LiveEpochs::initial`].
    pub fn initial() -> Self {
        Self::new(LiveEpochs::initial())
    }

    /// Read an atomic snapshot of the current live epochs.
    pub fn current(&self) -> LiveEpochs {
        *self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Monotonically advance `lease_epoch` to at least `next` (never regresses backward).
    /// Returns the resulting live `lease_epoch`.
    pub fn advance_lease(&self, next: LeaseEpoch) -> LeaseEpoch {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if next > guard.lease_epoch {
            guard.lease_epoch = next;
        }
        guard.lease_epoch
    }

    /// Monotonically advance `policy_epoch` to at least `next` (never regresses backward).
    /// Returns the resulting live `policy_epoch`.
    pub fn advance_policy(&self, next: PolicyEpoch) -> PolicyEpoch {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if next > guard.policy_epoch {
            guard.policy_epoch = next;
        }
        guard.policy_epoch
    }

    /// Monotonically advance `capability_epoch` to at least `next` (never regresses backward).
    /// Returns the resulting live `capability_epoch`.
    pub fn advance_capability(&self, next: CapabilityEpoch) -> CapabilityEpoch {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if next > guard.capability_epoch {
            guard.capability_epoch = next;
        }
        guard.capability_epoch
    }

    /// Checked `+1` increment of `lease_epoch`.
    pub fn bump_lease(&self) -> Result<LeaseEpoch, SdkError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = guard.lease_epoch.checked_next()?;
        guard.lease_epoch = next;
        Ok(next)
    }

    /// Checked `+1` increment of `policy_epoch`.
    pub fn bump_policy(&self) -> Result<PolicyEpoch, SdkError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = guard.policy_epoch.checked_next()?;
        guard.policy_epoch = next;
        Ok(next)
    }

    /// Checked `+1` increment of `capability_epoch`.
    pub fn bump_capability(&self) -> Result<CapabilityEpoch, SdkError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = guard.capability_epoch.checked_next()?;
        guard.capability_epoch = next;
        Ok(next)
    }

    /// Validate that the caller's `(lease, policy, cap)` exactly match the current live epochs.
    ///
    /// Returns [`SdkError::StaleEpoch`] on any mismatch (stale or out-of-range epoch).
    pub fn validate(
        &self,
        lease: LeaseEpoch,
        policy: PolicyEpoch,
        cap: CapabilityEpoch,
    ) -> Result<(), SdkError> {
        let current = self.current();
        if lease != current.lease_epoch
            || policy != current.policy_epoch
            || cap != current.capability_epoch
        {
            let mut mismatches = Vec::with_capacity(3);
            if lease != current.lease_epoch {
                mismatches.push(format!(
                    "lease_epoch (got {}, live {})",
                    lease.as_u64(),
                    current.lease_epoch.as_u64()
                ));
            }
            if policy != current.policy_epoch {
                mismatches.push(format!(
                    "policy_epoch (got {}, live {})",
                    policy.as_u64(),
                    current.policy_epoch.as_u64()
                ));
            }
            if cap != current.capability_epoch {
                mismatches.push(format!(
                    "capability_epoch (got {}, live {})",
                    cap.as_u64(),
                    current.capability_epoch.as_u64()
                ));
            }
            return Err(SdkError::StaleEpoch(format!(
                "epoch fence mismatch: {}",
                mismatches.join(", ")
            )));
        }
        Ok(())
    }
}

impl EpochProvider for LiveEpochFence {
    fn current_epochs(&self) -> EpochSnapshot {
        let current = self.current();
        EpochSnapshot {
            lease_epoch: current.lease_epoch,
            policy_epoch: current.policy_epoch,
            capability_epoch: current.capability_epoch,
        }
    }
}

impl Default for LiveEpochFence {
    fn default() -> Self {
        Self::initial()
    }
}
