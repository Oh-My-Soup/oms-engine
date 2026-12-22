use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

use crate::types::{Digest256, StoreKernelError};

verus! {

/// Pure spec predicate: all `u64` elements in `s` are pairwise distinct.
pub open spec fn all_distinct_u64_spec(s: Seq<u64>) -> bool {
    forall|i: int, j: int| 0 <= i < j < s.len() ==> s[i] != s[j]
}

/// Verified executable check that all key IDs in `ids` are pairwise distinct.
pub fn all_distinct_u64(ids: &[u64]) -> (res: bool)
    ensures
        res == all_distinct_u64_spec(ids@),
{
    let mut i: usize = 0;
    while i < ids.len()
        invariant
            0 <= i <= ids.len(),
            forall|a: int, b: int| 0 <= a < i && a < b < ids@.len() ==> ids@[a] != ids@[b],
        decreases ids.len() - i,
    {
        let mut j: usize = i + 1;
        while j < ids.len()
            invariant
                0 <= i < ids.len(),
                i + 1 <= j <= ids.len(),
                forall|a: int, b: int| 0 <= a < i && a < b < ids@.len() ==> ids@[a] != ids@[b],
                forall|b: int| (i + 1) <= b < j ==> ids@[i as int] != ids@[b],
            decreases ids.len() - j,
        {
            if ids[i] == ids[j] {
                assert(0 <= (i as int) < (j as int) < ids@.len());
                assert(ids@[i as int] == ids@[j as int]);
                return false;
            }
            j = j + 1;
        }
        i = i + 1;
    }
    true
}

/// Independently bootstrapped or rotated TUF Root metadata (RFC-0001 §5.1, R20).
#[derive(Debug, Clone)]
pub struct RootMeta {
    pub version: u64,
    pub threshold: u64,
    pub key_ids: Vec<u64>,
    pub expires_at: u64,
}

impl RootMeta {
    pub open spec fn well_formed_spec(&self) -> bool {
        &&& self.version >= 1
        &&& self.threshold >= 1
        &&& (self.threshold as nat) <= self.key_ids@.len()
        &&& all_distinct_u64_spec(self.key_ids@)
    }

    pub fn is_well_formed(&self) -> (res: bool)
        ensures
            res == self.well_formed_spec(),
    {
        if self.version == 0 || self.threshold == 0 {
            return false;
        }
        if (self.key_ids.len() as u64) < self.threshold {
            return false;
        }
        all_distinct_u64(&self.key_ids)
    }
}

/// TUF Timestamp metadata binding freshness & the consistent Snapshot version.
#[derive(Debug, Clone, Copy)]
pub struct TimestampMeta {
    pub version: u64,
    pub snapshot_version: u64,
    pub expires_at: u64,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for TimestampMeta {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for TimestampMeta {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.version == other.version
            && self.snapshot_version == other.snapshot_version
            && self.expires_at == other.expires_at
    }
}

impl Eq for TimestampMeta {}

/// TUF Snapshot metadata binding a consistent Targets metadata version.
#[derive(Debug, Clone, Copy)]
pub struct SnapshotMeta {
    pub version: u64,
    pub targets_version: u64,
    pub expires_at: u64,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for SnapshotMeta {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for SnapshotMeta {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.version == other.version
            && self.targets_version == other.targets_version
            && self.expires_at == other.expires_at
    }
}

impl Eq for SnapshotMeta {}

/// TUF Targets metadata binding an authenticated target artifact digest.
#[derive(Debug, Clone, Copy)]
pub struct TargetsMeta {
    pub version: u64,
    pub expires_at: u64,
    pub target_digest: Digest256,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for TargetsMeta {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for TargetsMeta {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.version == other.version
            && self.expires_at == other.expires_at
            && self.target_digest.equals(&other.target_digest)
    }
}

impl Eq for TargetsMeta {}

/// Authenticated activation receipt produced ONLY after full Root -> Timestamp -> Snapshot ->
/// Targets -> Digest verification succeeds.
#[derive(Debug, Clone, Copy)]
pub struct ActivatedTarget {
    pub root_version: u64,
    pub timestamp_version: u64,
    pub snapshot_version: u64,
    pub targets_version: u64,
    pub target_digest: Digest256,
    pub activated_at: u64,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ActivatedTarget {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ActivatedTarget {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.root_version == other.root_version
            && self.timestamp_version == other.timestamp_version
            && self.snapshot_version == other.snapshot_version
            && self.targets_version == other.targets_version
            && self.target_digest.equals(&other.target_digest)
            && self.activated_at == other.activated_at
    }
}

impl Eq for ActivatedTarget {}

/// Ghost evidence record proving that an `ActivatedTarget` passed the complete TUF chain + digest check.
#[derive(Clone, Copy)]
pub struct TufActivationWitness {
    pub root_version: u64,
    pub root_expires_at: u64,
    pub ts: TimestampMeta,
    pub snap: SnapshotMeta,
    pub targets: TargetsMeta,
    pub computed_digest: Digest256,
    pub verified_at: u64,
    pub verified_sigs: u64,
    pub required_threshold: u64,
}

impl TufActivationWitness {
    pub open spec fn valid_for(self, act: ActivatedTarget) -> bool {
        &&& self.root_version >= 1
        &&& self.required_threshold >= 1
        &&& self.verified_sigs >= self.required_threshold
        &&& self.verified_at < self.root_expires_at
        &&& self.verified_at < self.ts.expires_at
        &&& self.verified_at < self.snap.expires_at
        &&& self.verified_at < self.targets.expires_at
        &&& self.ts.version >= 1
        &&& self.snap.version >= 1
        &&& self.targets.version >= 1
        &&& self.snap.version == self.ts.snapshot_version
        &&& self.targets.version == self.snap.targets_version
        &&& self.computed_digest == self.targets.target_digest
        &&& act == (ActivatedTarget {
            root_version: self.root_version,
            timestamp_version: self.ts.version,
            snapshot_version: self.snap.version,
            targets_version: self.targets.version,
            target_digest: self.targets.target_digest,
            activated_at: self.verified_at,
        })
    }
}

/// Verus-verified TUF Metadata State Machine (RFC-0001 §5.1, R20, B5).
///
/// Enforces:
/// - Checked N -> N+1 root rotation with old + new threshold signatures and expiry validation.
/// - Monotonic high-water versions across Root, Timestamp, Snapshot, and Targets (never decrease).
/// - Freshness/expiry enforcement (`now < expires_at`) rejecting freeze attacks.
/// - Mix-and-match protection (`snap.version == ts.snapshot_version`, `targets.version == snap.targets_version`).
/// - Cryptographic digest matching (`computed_artifact_digest == targets.target_digest`) prior to activation.
#[derive(Clone)]
pub struct TufVerifierState {
    root: RootMeta,
    high_water_root: u64,
    high_water_ts: u64,
    high_water_snap: u64,
    high_water_targets: u64,
    accepted_timestamp: Option<TimestampMeta>,
    accepted_snapshot: Option<SnapshotMeta>,
    active_target: Option<ActivatedTarget>,
    #[allow(dead_code, reason = "only the proofs read this field")]
    activation_witness: Ghost<Option<TufActivationWitness>>,
}

impl TufVerifierState {
    pub closed spec fn root_spec(&self) -> RootMeta {
        self.root
    }

    pub closed spec fn high_water_root_spec(&self) -> u64 {
        self.high_water_root
    }

    pub closed spec fn high_water_ts_spec(&self) -> u64 {
        self.high_water_ts
    }

    pub closed spec fn high_water_snap_spec(&self) -> u64 {
        self.high_water_snap
    }

    pub closed spec fn high_water_targets_spec(&self) -> u64 {
        self.high_water_targets
    }

    pub closed spec fn accepted_timestamp_spec(&self) -> Option<TimestampMeta> {
        self.accepted_timestamp
    }

    pub closed spec fn accepted_snapshot_spec(&self) -> Option<SnapshotMeta> {
        self.accepted_snapshot
    }

    pub closed spec fn active_target_spec(&self) -> Option<ActivatedTarget> {
        self.active_target
    }

    pub closed spec fn activation_witness_spec(&self) -> Option<TufActivationWitness> {
        self.activation_witness@
    }

    /// Inductive state invariant (`Init ==> Inv`, `Inv && Step ==> Inv`).
    pub open spec fn well_formed(&self) -> bool {
        &&& self.root_spec().well_formed_spec()
        &&& self.high_water_root_spec() == self.root_spec().version
        &&& match self.accepted_timestamp_spec() {
            None => self.accepted_snapshot_spec().is_none(),
            Some(ts) => ts.version >= 1 && ts.version <= self.high_water_ts_spec(),
        }
        &&& match self.accepted_snapshot_spec() {
            None => true,
            Some(snap) => {
                &&& self.accepted_timestamp_spec().is_some()
                &&& snap.version >= 1
                &&& snap.version <= self.high_water_snap_spec()
                &&& snap.version == self.accepted_timestamp_spec().unwrap().snapshot_version
            }
        }
        &&& match self.active_target_spec() {
            None => self.activation_witness_spec().is_none(),
            Some(act) => {
                &&& self.activation_witness_spec().is_some()
                &&& self.activation_witness_spec().unwrap().valid_for(act)
                &&& act.root_version <= self.high_water_root_spec()
                &&& act.timestamp_version <= self.high_water_ts_spec()
                &&& act.snapshot_version <= self.high_water_snap_spec()
                &&& act.targets_version <= self.high_water_targets_spec()
            }
        }
    }

    /// Bootstrap a new `TufVerifierState` from an independently trusted local `RootMeta`.
    ///
    /// Establishes `Init ==> Inv` and rejects malformed or expired bootstrap roots.
    pub fn bootstrap(initial_root: RootMeta, now: u64) -> (res: Result<Self, StoreKernelError>)
        ensures
            !initial_root.well_formed_spec() ==> (
                res.is_err() && res.err().unwrap() == StoreKernelError::InvalidBootstrapRoot
            ),
            initial_root.well_formed_spec() && now >= initial_root.expires_at ==> (
                res.is_err() && res.err().unwrap() == StoreKernelError::MetadataExpired
            ),
            initial_root.well_formed_spec() && now < initial_root.expires_at ==> (
                res.is_ok()
                && res.unwrap().well_formed()
                && res.unwrap().root_spec() == initial_root
                && res.unwrap().high_water_root_spec() == initial_root.version
                && res.unwrap().high_water_ts_spec() == 0
                && res.unwrap().high_water_snap_spec() == 0
                && res.unwrap().high_water_targets_spec() == 0
                && res.unwrap().accepted_timestamp_spec().is_none()
                && res.unwrap().accepted_snapshot_spec().is_none()
                && res.unwrap().active_target_spec().is_none()
            ),
    {
        if !initial_root.is_well_formed() {
            return Err(StoreKernelError::InvalidBootstrapRoot);
        }
        if now >= initial_root.expires_at {
            return Err(StoreKernelError::MetadataExpired);
        }
        let hw_root = initial_root.version;
        Ok(TufVerifierState {
            root: initial_root,
            high_water_root: hw_root,
            high_water_ts: 0,
            high_water_snap: 0,
            high_water_targets: 0,
            accepted_timestamp: None,
            accepted_snapshot: None,
            active_target: None,
            activation_witness: Ghost(None),
        })
    }

    pub fn current_root(&self) -> (res: &RootMeta)
        ensures
            *res == self.root_spec(),
    {
        &self.root
    }

    pub fn high_water_root(&self) -> (res: u64)
        ensures
            res == self.high_water_root_spec(),
    {
        self.high_water_root
    }

    pub fn high_water_timestamp(&self) -> (res: u64)
        ensures
            res == self.high_water_ts_spec(),
    {
        self.high_water_ts
    }

    pub fn high_water_snapshot(&self) -> (res: u64)
        ensures
            res == self.high_water_snap_spec(),
    {
        self.high_water_snap
    }

    pub fn high_water_targets(&self) -> (res: u64)
        ensures
            res == self.high_water_targets_spec(),
    {
        self.high_water_targets
    }

    pub fn accepted_timestamp(&self) -> (res: Option<TimestampMeta>)
        ensures
            res == self.accepted_timestamp_spec(),
    {
        self.accepted_timestamp
    }

    pub fn accepted_snapshot(&self) -> (res: Option<SnapshotMeta>)
        ensures
            res == self.accepted_snapshot_spec(),
    {
        self.accepted_snapshot
    }

    pub fn active_target(&self) -> (res: Option<ActivatedTarget>)
        ensures
            res == self.active_target_spec(),
    {
        self.active_target
    }

    /// Checked TUF Root key rotation (version `N -> N + 1`).
    ///
    /// Requires:
    /// - `old.version < u64::MAX` (checked arithmetic, no wrap),
    /// - `new_root.version == old.version + 1` (rejects rollback & version skips),
    /// - `new_root.well_formed_spec()`,
    /// - `valid_old_root_sigs >= old.threshold` and `valid_new_root_sigs >= new_root.threshold`,
    /// - `now < new_root.expires_at`.
    ///
    /// Clears in-flight `accepted_timestamp` / `accepted_snapshot` so subsequent role metadata must
    /// be verified under the rotated root, while strictly preserving all monotonic high-water marks.
    pub fn apply_root_rotation(
        &mut self,
        new_root: RootMeta,
        valid_old_root_sigs: u64,
        valid_new_root_sigs: u64,
        now: u64,
    ) -> (res: Result<(), StoreKernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            // High-water marks NEVER decrease
            final(self).high_water_root_spec() >= old(self).high_water_root_spec(),
            final(self).high_water_ts_spec() >= old(self).high_water_ts_spec(),
            final(self).high_water_snap_spec() >= old(self).high_water_snap_spec(),
            final(self).high_water_targets_spec() >= old(self).high_water_targets_spec(),
            // Rejection guarantees (fail-closed + state unchanged)
            res.is_err() ==> *final(self) == *old(self),
            old(self).root_spec().version == u64::MAX ==> (
                res == Err::<(), StoreKernelError>(StoreKernelError::RootVersionOverflow)
            ),
            (old(self).root_spec().version < u64::MAX && new_root.version != old(self).root_spec().version + 1) ==> (
                res == Err::<(), StoreKernelError>(StoreKernelError::RootVersionMismatch)
            ),
            now >= new_root.expires_at ==> res.is_err(),
            valid_old_root_sigs < old(self).root_spec().threshold ==> res.is_err(),
            valid_new_root_sigs < new_root.threshold ==> res.is_err(),
            !new_root.well_formed_spec() ==> res.is_err(),
            // Exact soundness & completeness guarantee (if-and-only-if)
            res.is_ok() <==> (
                old(self).root_spec().version < u64::MAX
                && new_root.version == old(self).root_spec().version + 1
                && new_root.well_formed_spec()
                && valid_old_root_sigs >= old(self).root_spec().threshold
                && valid_new_root_sigs >= new_root.threshold
                && now < new_root.expires_at
            ),
            res.is_ok() ==> (
                final(self).root_spec() == new_root
                && final(self).high_water_root_spec() == new_root.version
                && final(self).high_water_ts_spec() == old(self).high_water_ts_spec()
                && final(self).high_water_snap_spec() == old(self).high_water_snap_spec()
                && final(self).high_water_targets_spec() == old(self).high_water_targets_spec()
                && final(self).accepted_timestamp_spec().is_none()
                && final(self).accepted_snapshot_spec().is_none()
            ),
    {
        if self.root.version == u64::MAX {
            return Err(StoreKernelError::RootVersionOverflow);
        }
        let expected_version = self.root.version + 1;
        if new_root.version != expected_version {
            return Err(StoreKernelError::RootVersionMismatch);
        }
        if !new_root.is_well_formed() {
            return Err(StoreKernelError::InvalidNewRootMetadata);
        }
        if valid_old_root_sigs < self.root.threshold {
            return Err(StoreKernelError::InsufficientOldRootSignatures);
        }
        if valid_new_root_sigs < new_root.threshold {
            return Err(StoreKernelError::InsufficientNewRootSignatures);
        }
        if now >= new_root.expires_at {
            return Err(StoreKernelError::MetadataExpired);
        }

        self.root = new_root;
        self.high_water_root = expected_version;
        self.accepted_timestamp = None;
        self.accepted_snapshot = None;
        Ok(())
    }

    /// Verify TUF Timestamp metadata against the current trusted root and persisted high-water mark.
    pub fn verify_timestamp(
        &mut self,
        ts: TimestampMeta,
        valid_sigs: u64,
        now: u64,
    ) -> (res: Result<(), StoreKernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            // High-water marks NEVER decrease
            final(self).high_water_root_spec() >= old(self).high_water_root_spec(),
            final(self).high_water_ts_spec() >= old(self).high_water_ts_spec(),
            final(self).high_water_snap_spec() >= old(self).high_water_snap_spec(),
            final(self).high_water_targets_spec() >= old(self).high_water_targets_spec(),
            res.is_err() ==> *final(self) == *old(self),
            // Rejects expired root, expired timestamp, rollback, or insufficient signatures
            now >= old(self).root_spec().expires_at ==> res.is_err(),
            ts.version == 0 || ts.version < old(self).high_water_ts_spec() ==> res.is_err(),
            now >= ts.expires_at ==> res.is_err(),
            valid_sigs < old(self).root_spec().threshold ==> res.is_err(),
            res.is_ok() <==> (
                now < old(self).root_spec().expires_at
                && ts.version >= 1
                && ts.version >= old(self).high_water_ts_spec()
                && now < ts.expires_at
                && valid_sigs >= old(self).root_spec().threshold
            ),
            res.is_ok() ==> (
                final(self).root_spec() == old(self).root_spec()
                && final(self).high_water_root_spec() == old(self).high_water_root_spec()
                && final(self).high_water_ts_spec() == ts.version
                && final(self).high_water_snap_spec() == old(self).high_water_snap_spec()
                && final(self).high_water_targets_spec() == old(self).high_water_targets_spec()
                && final(self).accepted_timestamp_spec() == Some(ts)
                && final(self).accepted_snapshot_spec().is_none()
            ),
    {
        if now >= self.root.expires_at {
            return Err(StoreKernelError::RootExpired);
        }
        if ts.version == 0 || ts.version < self.high_water_ts {
            return Err(StoreKernelError::TimestampRollback);
        }
        if now >= ts.expires_at {
            return Err(StoreKernelError::MetadataExpired);
        }
        if valid_sigs < self.root.threshold {
            return Err(StoreKernelError::InsufficientRoleSignatures);
        }

        self.high_water_ts = ts.version;
        self.accepted_timestamp = Some(ts);
        self.accepted_snapshot = None;
        Ok(())
    }

    /// Verify TUF Snapshot metadata against the accepted Timestamp and persisted high-water mark.
    pub fn verify_snapshot(
        &mut self,
        snap: SnapshotMeta,
        valid_sigs: u64,
        now: u64,
    ) -> (res: Result<(), StoreKernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            // High-water marks NEVER decrease
            final(self).high_water_root_spec() >= old(self).high_water_root_spec(),
            final(self).high_water_ts_spec() >= old(self).high_water_ts_spec(),
            final(self).high_water_snap_spec() >= old(self).high_water_snap_spec(),
            final(self).high_water_targets_spec() >= old(self).high_water_targets_spec(),
            res.is_err() ==> *final(self) == *old(self),
            // Rejects missing/expired prerequisite, expired snapshot, mix-and-match, rollback, weak sigs
            now >= old(self).root_spec().expires_at ==> res.is_err(),
            old(self).accepted_timestamp_spec().is_none() ==> res.is_err(),
            (old(self).accepted_timestamp_spec().is_some()
                && now >= old(self).accepted_timestamp_spec().unwrap().expires_at) ==> res.is_err(),
            (old(self).accepted_timestamp_spec().is_some()
                && snap.version != old(self).accepted_timestamp_spec().unwrap().snapshot_version) ==> res.is_err(),
            snap.version == 0 || snap.version < old(self).high_water_snap_spec() ==> res.is_err(),
            now >= snap.expires_at ==> res.is_err(),
            valid_sigs < old(self).root_spec().threshold ==> res.is_err(),
            res.is_ok() <==> (
                now < old(self).root_spec().expires_at
                && old(self).accepted_timestamp_spec().is_some()
                && now < old(self).accepted_timestamp_spec().unwrap().expires_at
                && snap.version == old(self).accepted_timestamp_spec().unwrap().snapshot_version
                && snap.version >= 1
                && snap.version >= old(self).high_water_snap_spec()
                && now < snap.expires_at
                && valid_sigs >= old(self).root_spec().threshold
            ),
            res.is_ok() ==> (
                final(self).root_spec() == old(self).root_spec()
                && final(self).high_water_root_spec() == old(self).high_water_root_spec()
                && final(self).high_water_ts_spec() == old(self).high_water_ts_spec()
                && final(self).high_water_snap_spec() == snap.version
                && final(self).high_water_targets_spec() == old(self).high_water_targets_spec()
                && final(self).accepted_timestamp_spec() == old(self).accepted_timestamp_spec()
                && final(self).accepted_snapshot_spec() == Some(snap)
            ),
    {
        if now >= self.root.expires_at {
            return Err(StoreKernelError::RootExpired);
        }
        let ts = match self.accepted_timestamp {
            Some(ts) => ts,
            None => return Err(StoreKernelError::MissingVerifiedTimestamp),
        };
        if now >= ts.expires_at {
            return Err(StoreKernelError::MetadataExpired);
        }
        if snap.version != ts.snapshot_version {
            return Err(StoreKernelError::SnapshotVersionMismatch);
        }
        if snap.version == 0 || snap.version < self.high_water_snap {
            return Err(StoreKernelError::SnapshotRollback);
        }
        if now >= snap.expires_at {
            return Err(StoreKernelError::MetadataExpired);
        }
        if valid_sigs < self.root.threshold {
            return Err(StoreKernelError::InsufficientRoleSignatures);
        }

        self.high_water_snap = snap.version;
        self.accepted_snapshot = Some(snap);
        Ok(())
    }

    /// Verify TUF Targets metadata and artifact digest, activating ONLY when the complete
    /// Root -> Timestamp -> Snapshot -> Targets chain is fresh, consistent, non-rolled-back,
    /// threshold-signed, and matches `computed_artifact_digest`.
    pub fn verify_targets_and_activate(
        &mut self,
        targets: TargetsMeta,
        computed_artifact_digest: Digest256,
        valid_sigs: u64,
        now: u64,
    ) -> (res: Result<ActivatedTarget, StoreKernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            // High-water marks NEVER decrease
            final(self).high_water_root_spec() >= old(self).high_water_root_spec(),
            final(self).high_water_ts_spec() >= old(self).high_water_ts_spec(),
            final(self).high_water_snap_spec() >= old(self).high_water_snap_spec(),
            final(self).high_water_targets_spec() >= old(self).high_water_targets_spec(),
            res.is_err() ==> *final(self) == *old(self),
            // Rejects any missing chain link, expiry, mix-and-match, rollback, weak sigs, or digest mismatch
            now >= old(self).root_spec().expires_at ==> res.is_err(),
            old(self).accepted_timestamp_spec().is_none() ==> res.is_err(),
            old(self).accepted_snapshot_spec().is_none() ==> res.is_err(),
            (old(self).accepted_timestamp_spec().is_some()
                && now >= old(self).accepted_timestamp_spec().unwrap().expires_at) ==> res.is_err(),
            (old(self).accepted_snapshot_spec().is_some()
                && now >= old(self).accepted_snapshot_spec().unwrap().expires_at) ==> res.is_err(),
            (old(self).accepted_snapshot_spec().is_some()
                && targets.version != old(self).accepted_snapshot_spec().unwrap().targets_version) ==> res.is_err(),
            targets.version == 0 || targets.version < old(self).high_water_targets_spec() ==> res.is_err(),
            now >= targets.expires_at ==> res.is_err(),
            valid_sigs < old(self).root_spec().threshold ==> res.is_err(),
            computed_artifact_digest != targets.target_digest ==> res.is_err(),
            // Activation soundness & completeness guarantee
            res.is_ok() <==> (
                now < old(self).root_spec().expires_at
                && old(self).accepted_timestamp_spec().is_some()
                && old(self).accepted_snapshot_spec().is_some()
                && now < old(self).accepted_timestamp_spec().unwrap().expires_at
                && now < old(self).accepted_snapshot_spec().unwrap().expires_at
                && now < targets.expires_at
                && old(self).accepted_snapshot_spec().unwrap().version
                    == old(self).accepted_timestamp_spec().unwrap().snapshot_version
                && targets.version == old(self).accepted_snapshot_spec().unwrap().targets_version
                && targets.version >= 1
                && targets.version >= old(self).high_water_targets_spec()
                && valid_sigs >= old(self).root_spec().threshold
                && computed_artifact_digest == targets.target_digest
            ),
            res.is_ok() ==> (
                final(self).root_spec() == old(self).root_spec()
                && final(self).high_water_root_spec() == old(self).high_water_root_spec()
                && final(self).high_water_ts_spec() == old(self).high_water_ts_spec()
                && final(self).high_water_snap_spec() == old(self).high_water_snap_spec()
                && final(self).high_water_targets_spec() == targets.version
                && final(self).accepted_timestamp_spec() == old(self).accepted_timestamp_spec()
                && final(self).accepted_snapshot_spec() == old(self).accepted_snapshot_spec()
                && final(self).active_target_spec() == Some(res.unwrap())
                && res.unwrap() == (ActivatedTarget {
                    root_version: old(self).root_spec().version,
                    timestamp_version: old(self).accepted_timestamp_spec().unwrap().version,
                    snapshot_version: old(self).accepted_snapshot_spec().unwrap().version,
                    targets_version: targets.version,
                    target_digest: targets.target_digest,
                    activated_at: now,
                })
            ),
    {
        if now >= self.root.expires_at {
            return Err(StoreKernelError::RootExpired);
        }
        let ts = match self.accepted_timestamp {
            Some(ts) => ts,
            None => return Err(StoreKernelError::MissingVerifiedTimestamp),
        };
        if now >= ts.expires_at {
            return Err(StoreKernelError::MetadataExpired);
        }
        let snap = match self.accepted_snapshot {
            Some(snap) => snap,
            None => return Err(StoreKernelError::MissingVerifiedSnapshot),
        };
        if now >= snap.expires_at {
            return Err(StoreKernelError::MetadataExpired);
        }
        if snap.version != ts.snapshot_version {
            return Err(StoreKernelError::SnapshotVersionMismatch);
        }
        if targets.version != snap.targets_version {
            return Err(StoreKernelError::TargetsVersionMismatch);
        }
        if targets.version == 0 || targets.version < self.high_water_targets {
            return Err(StoreKernelError::TargetsRollback);
        }
        if now >= targets.expires_at {
            return Err(StoreKernelError::MetadataExpired);
        }
        if valid_sigs < self.root.threshold {
            return Err(StoreKernelError::InsufficientRoleSignatures);
        }
        if !computed_artifact_digest.equals(&targets.target_digest) {
            return Err(StoreKernelError::ArtifactDigestMismatch);
        }

        let activated = ActivatedTarget {
            root_version: self.root.version,
            timestamp_version: ts.version,
            snapshot_version: snap.version,
            targets_version: targets.version,
            target_digest: targets.target_digest,
            activated_at: now,
        };

        let ghost witness = TufActivationWitness {
            root_version: self.root.version,
            root_expires_at: self.root.expires_at,
            ts,
            snap,
            targets,
            computed_digest: computed_artifact_digest,
            verified_at: now,
            verified_sigs: valid_sigs,
            required_threshold: self.root.threshold,
        };

        self.high_water_targets = targets.version;
        self.active_target = Some(activated);
        self.activation_witness = Ghost(Some(witness));
        Ok(activated)
    }
}

} // verus!
