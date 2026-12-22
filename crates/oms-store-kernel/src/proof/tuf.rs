use vstd::prelude::*;

#[cfg(verus_only)]
use crate::tuf::ActivatedTarget;
#[cfg(verus_only)]
use crate::types::StoreKernelError;
use crate::{
    tuf::{RootMeta, SnapshotMeta, TargetsMeta, TimestampMeta, TufVerifierState},
    types::Digest256,
};

verus! {

/// Proves transitive monotonicity of TUF high-water marks across two consecutive transitions.
pub proof fn lemma_tuf_high_water_monotonic_transitive(
    r0: u64,
    r1: u64,
    r2: u64,
    ts0: u64,
    ts1: u64,
    ts2: u64,
    sn0: u64,
    sn1: u64,
    sn2: u64,
    tg0: u64,
    tg1: u64,
    tg2: u64,
)
    requires
        r0 <= r1 && r1 <= r2,
        ts0 <= ts1 && ts1 <= ts2,
        sn0 <= sn1 && sn1 <= sn2,
        tg0 <= tg1 && tg1 <= tg2,
    ensures
        r0 <= r2,
        ts0 <= ts2,
        sn0 <= sn2,
        tg0 <= tg2,
{
}

/// Proves that any activated target in a well-formed `TufVerifierState` has a complete, fresh,
/// matching Root -> Timestamp -> Snapshot -> Targets chain AND exact artifact digest match.
pub proof fn lemma_tuf_active_target_has_complete_verified_chain(
    st: TufVerifierState,
    act: ActivatedTarget,
)
    requires
        st.well_formed(),
        st.active_target_spec() == Some(act),
    ensures
        st.activation_witness_spec().is_some(),
        st.activation_witness_spec().unwrap().valid_for(act),
        st.activation_witness_spec().unwrap().computed_digest == act.target_digest,
        st.activation_witness_spec().unwrap().snap.version
            == st.activation_witness_spec().unwrap().ts.snapshot_version,
        st.activation_witness_spec().unwrap().targets.version
            == st.activation_witness_spec().unwrap().snap.targets_version,
        st.activation_witness_spec().unwrap().verified_at
            < st.activation_witness_spec().unwrap().root_expires_at,
        st.activation_witness_spec().unwrap().verified_at
            < st.activation_witness_spec().unwrap().ts.expires_at,
        st.activation_witness_spec().unwrap().verified_at
            < st.activation_witness_spec().unwrap().snap.expires_at,
        st.activation_witness_spec().unwrap().verified_at
            < st.activation_witness_spec().unwrap().targets.expires_at,
{
}

/// Verified executable proof that expired, rolled-back, mix-and-match, and wrong-digest
/// inputs are ALL rejected without mutating TUF state.
pub fn verified_tuf_attack_rejections_witness(
    mut st: TufVerifierState,
    ts_v5: TimestampMeta,
    snap_v10: SnapshotMeta,
    targets_v20: TargetsMeta,
    wrong_digest: Digest256,
    now: u64,
)
    requires
        st.well_formed(),
        st.root_spec().threshold == 2,
        now < st.root_spec().expires_at,
        ts_v5.version == 5,
        ts_v5.version >= st.high_water_ts_spec(),
        ts_v5.snapshot_version == 10,
        now < ts_v5.expires_at,
        snap_v10.version == 10,
        snap_v10.version >= st.high_water_snap_spec(),
        snap_v10.targets_version == 20,
        now < snap_v10.expires_at,
        targets_v20.version == 20,
        targets_v20.version >= st.high_water_targets_spec(),
        now < targets_v20.expires_at,
        wrong_digest != targets_v20.target_digest,
{
    // 1. Expired timestamp is rejected
    let expired_ts = TimestampMeta {
        version: 5,
        snapshot_version: 10,
        expires_at: now,
    };
    let _r_exp = st.verify_timestamp(expired_ts, 2, now);
    assert(_r_exp.is_err());

    // 2. Accept fresh timestamp v5
    let _r_ts = st.verify_timestamp(ts_v5, 2, now);
    assert(_r_ts.is_ok());

    // 3. Rolled-back timestamp v4 is rejected
    let rollback_ts = TimestampMeta {
        version: 4,
        snapshot_version: 10,
        expires_at: ts_v5.expires_at,
    };
    let _r_rb = st.verify_timestamp(rollback_ts, 2, now);
    assert(_r_rb.is_err());

    // 4. Mix-and-match snapshot (version 11 != ts.snapshot_version 10) is rejected
    let mismatch_snap = SnapshotMeta {
        version: 11,
        targets_version: 20,
        expires_at: snap_v10.expires_at,
    };
    let _r_mm = st.verify_snapshot(mismatch_snap, 2, now);
    assert(_r_mm.is_err());

    // 5. Accept matching snapshot v10
    let _r_sn = st.verify_snapshot(snap_v10, 2, now);
    assert(_r_sn.is_ok());

    // 6. Wrong artifact digest is rejected
    let _r_bad_dig = st.verify_targets_and_activate(targets_v20, wrong_digest, 2, now);
    assert(_r_bad_dig.is_err());
}

/// **Non-Vacuity Executable Trace**:
/// Full reachable Root v1 -> Root Rotation v1->v2 -> Timestamp v1 -> Snapshot v2 -> Targets v3 ->
/// Activate trace verified end-to-end inside Verus.
pub fn verified_tuf_full_activation_trace_non_vacuity() {
    let mut keys_v1: Vec<u64> = Vec::new();
    keys_v1.push(101);
    keys_v1.push(102);

    let root_v1 = RootMeta {
        version: 1,
        threshold: 2,
        key_ids: keys_v1,
        expires_at: 1000,
    };
    assert(root_v1.well_formed_spec()) by {
        assert(root_v1.key_ids@.len() == 2);
        assert(root_v1.key_ids@[0] == 101 && root_v1.key_ids@[1] == 102);
    };

    let boot = TufVerifierState::bootstrap(root_v1, 100);
    assert(boot.is_ok());
    let mut st = boot.unwrap();
    let _hw_r1 = st.high_water_root();
    assert(_hw_r1 == 1);

    // Rotate Root v1 -> v2 (with distinct key set + threshold 2)
    let mut keys_v2: Vec<u64> = Vec::new();
    keys_v2.push(201);
    keys_v2.push(202);
    keys_v2.push(203);

    let root_v2 = RootMeta {
        version: 2,
        threshold: 2,
        key_ids: keys_v2,
        expires_at: 2000,
    };
    assert(root_v2.well_formed_spec()) by {
        assert(root_v2.key_ids@.len() == 3);
        assert(root_v2.key_ids@[0] == 201 && root_v2.key_ids@[1] == 202 && root_v2.key_ids@[2] == 203);
    };

    let _rot = st.apply_root_rotation(root_v2, 2, 2, 150);
    assert(_rot.is_ok());
    let _hw_r2 = st.high_water_root();
    assert(_hw_r2 == 2);

    // Verify Timestamp v1 -> Snapshot v2 -> Targets v3 -> Activate
    let ts = TimestampMeta {
        version: 1,
        snapshot_version: 2,
        expires_at: 500,
    };
    let _ts_res = st.verify_timestamp(ts, 2, 200);
    assert(_ts_res.is_ok());
    let _hw_ts = st.high_water_timestamp();
    assert(_hw_ts == 1);

    let snap = SnapshotMeta {
        version: 2,
        targets_version: 3,
        expires_at: 600,
    };
    let _snap_res = st.verify_snapshot(snap, 2, 200);
    assert(_snap_res.is_ok());
    let _hw_sn = st.high_water_snapshot();
    assert(_hw_sn == 2);

    let digest = Digest256::new(0x1111, 0x2222, 0x3333, 0x4444);
    let targets = TargetsMeta {
        version: 3,
        expires_at: 700,
        target_digest: digest,
    };
    let act_res = st.verify_targets_and_activate(targets, digest, 2, 200);
    assert(act_res.is_ok());
    let _act = act_res.unwrap();
    assert(_act.root_version == 2);
    assert(_act.timestamp_version == 1);
    assert(_act.snapshot_version == 2);
    assert(_act.targets_version == 3);
    assert(_act.target_digest == digest);
    let _hw_tg = st.high_water_targets();
    assert(_hw_tg == 3);

    // Confirm rejecting root version skip (v2 -> v4) preserves state
    let mut keys_v4: Vec<u64> = Vec::new();
    keys_v4.push(401);
    keys_v4.push(402);
    let bad_root_v4 = RootMeta {
        version: 4,
        threshold: 2,
        key_ids: keys_v4,
        expires_at: 3000,
    };
    let _skip_res = st.apply_root_rotation(bad_root_v4, 2, 2, 250);
    assert(_skip_res == Err::<(), StoreKernelError>(StoreKernelError::RootVersionMismatch));
    let _hw_r_after = st.high_water_root();
    assert(_hw_r_after == 2);
}

} // verus!
