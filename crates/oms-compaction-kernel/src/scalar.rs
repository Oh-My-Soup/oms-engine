use vstd::prelude::*;

pub use crate::types::CompactionKernelError;

verus! {

/// Coordinate-safe maximum model-visible screenshot width (`1280 px`, RFC-0001 §7 Phase 4,
/// `oms-tool-desktop` & `oms-tool-browser`).
pub const MAX_CAPTURE_W: u32 = 1280;

/// Coordinate-safe maximum model-visible screenshot height (`896 px`, RFC-0001 §7 Phase 4,
/// `oms-tool-desktop` & `oms-tool-browser`).
pub const MAX_CAPTURE_H: u32 = 896;

// ============================================================================
// 1D Coordinate Projection Specification & Arithmetic Lemmas
// ============================================================================

/// Pure specification of 1D integer coordinate projection `floor((coord * native_dim) / cap_dim)`.
pub open spec fn project_coord_1d_spec(coord: nat, cap_dim: nat, native_dim: nat) -> nat {
    if cap_dim == 0 {
        0
    } else {
        (coord * native_dim) / cap_dim
    }
}

/// **Strict In-Bounds Projection Lemma**:
/// Whenever `0 <= coord < cap_dim` (`cap_dim > 0, native_dim > 0`),
/// `(coord * native_dim) / cap_dim < native_dim`.
pub proof fn lemma_project_coord_in_bounds(coord: nat, cap_dim: nat, native_dim: nat)
    requires
        cap_dim > 0,
        native_dim > 0,
        coord < cap_dim,
    ensures
        project_coord_1d_spec(coord, cap_dim, native_dim) < native_dim,
{
    assert(coord * native_dim < cap_dim * native_dim) by (nonlinear_arith)
        requires
            coord < cap_dim,
            native_dim > 0;
    let q: nat = (coord * native_dim) / cap_dim;
    assert(q * cap_dim <= coord * native_dim) by (nonlinear_arith)
        requires
            cap_dim > 0,
            q == (coord * native_dim) / cap_dim;
    assert(q < native_dim) by (nonlinear_arith)
        requires
            cap_dim > 0,
            q * cap_dim <= coord * native_dim,
            coord * native_dim < cap_dim * native_dim;
}

/// **1D Coordinate Projection Monotonicity Lemma**:
/// `c1 <= c2 ==> (c1 * native_dim) / cap_dim <= (c2 * native_dim) / cap_dim`.
pub proof fn lemma_project_coord_monotonic(c1: nat, c2: nat, cap_dim: nat, native_dim: nat)
    requires
        cap_dim > 0,
        c1 <= c2,
    ensures
        project_coord_1d_spec(c1, cap_dim, native_dim)
            <= project_coord_1d_spec(c2, cap_dim, native_dim),
{
    assert(c1 * native_dim <= c2 * native_dim) by (nonlinear_arith)
        requires
            c1 <= c2;
    let q1: nat = (c1 * native_dim) / cap_dim;
    assert(q1 * cap_dim <= c1 * native_dim) by (nonlinear_arith)
        requires
            cap_dim > 0,
            q1 == (c1 * native_dim) / cap_dim;
    assert(q1 <= (c2 * native_dim) / cap_dim) by (nonlinear_arith)
        requires
            cap_dim > 0,
            q1 * cap_dim <= c1 * native_dim,
            c1 * native_dim <= c2 * native_dim;
}

/// **1:1 Unscaled Capture Identity Lemma**:
/// When `cap_dim == native_dim > 0`, `project_coord_1d_spec(coord, cap_dim, native_dim) == coord`.
pub proof fn lemma_project_coord_identity(coord: nat, dim: nat)
    requires
        dim > 0,
    ensures
        project_coord_1d_spec(coord, dim, dim) == coord,
{
    assert((coord * dim) / dim == coord) by (nonlinear_arith)
        requires
            dim > 0;
}

// ============================================================================
// Verified Capture Dimension Fitting & Model->Native Coordinate Projection
// ============================================================================

/// Compute aspect-preserving capture dimensions `(cap_w, cap_h)` bounded by `(max_w, max_h)`
/// without upscaling, using pure widened `u64` integer cross-multiplication (zero floats,
/// zero overflow):
/// - Guarantees `1 <= cap_w <= max_w` and `1 <= cap_h <= max_h`,
/// - Guarantees `cap_w <= native_w` and `cap_h <= native_h`,
/// - Preserves exact `(native_w, native_h)` whenever `native_w <= max_w && native_h <= max_h`.
pub fn fit_capture_dimensions(
    native_w: u32,
    native_h: u32,
    max_w: u32,
    max_h: u32,
) -> (res: Result<(u32, u32), CompactionKernelError>)
    ensures
        (native_w == 0 || native_h == 0 || max_w == 0 || max_h == 0) ==>
            res == Err::<(u32, u32), CompactionKernelError>(CompactionKernelError::ZeroDimension),
        (native_w >= 1 && native_h >= 1 && max_w >= 1 && max_h >= 1) ==> {
            &&& res.is_ok()
            &&& {
                let (cap_w, cap_h) = res.unwrap();
                &&& 1 <= cap_w && cap_w <= max_w
                &&& 1 <= cap_h && cap_h <= max_h
                &&& cap_w <= native_w && cap_h <= native_h
                &&& ((native_w <= max_w && native_h <= max_h)
                    ==> (cap_w == native_w && cap_h == native_h))
            }
        },
{
    if native_w == 0 || native_h == 0 || max_w == 0 || max_h == 0 {
        return Err(CompactionKernelError::ZeroDimension);
    }
    if native_w <= max_w && native_h <= max_h {
        return Ok((native_w, native_h));
    }

    let nw64: u64 = native_w as u64;
    let nh64: u64 = native_h as u64;
    let mw64: u64 = max_w as u64;
    let mh64: u64 = max_h as u64;

    proof {
        assert((mw64 as nat) * (nh64 as nat) <= (u64::MAX as nat)) by (nonlinear_arith)
            requires
                (mw64 as nat) <= (u32::MAX as nat),
                (nh64 as nat) <= (u32::MAX as nat);
        assert((mh64 as nat) * (nw64 as nat) <= (u64::MAX as nat)) by (nonlinear_arith)
            requires
                (mh64 as nat) <= (u32::MAX as nat),
                (nw64 as nat) <= (u32::MAX as nat);
        assert((nh64 as nat) * (mw64 as nat) + ((nw64 as nat) / 2) <= (u64::MAX as nat))
            by (nonlinear_arith)
            requires
                (nh64 as nat) <= (u32::MAX as nat),
                (mw64 as nat) <= (u32::MAX as nat),
                (nw64 as nat) <= (u32::MAX as nat);
        assert((nw64 as nat) * (mh64 as nat) + ((nh64 as nat) / 2) <= (u64::MAX as nat))
            by (nonlinear_arith)
            requires
                (nw64 as nat) <= (u32::MAX as nat),
                (mh64 as nat) <= (u32::MAX as nat),
                (nh64 as nat) <= (u32::MAX as nat);
    }

    let lhs: u64 = mw64 * nh64;
    let rhs: u64 = mh64 * nw64;

    if lhs <= rhs {
        proof {
            assert(max_w < native_w) by (nonlinear_arith)
                requires
                    native_w >= 1,
                    native_h >= 1,
                    max_w >= 1,
                    max_h >= 1,
                    !(native_w <= max_w && native_h <= max_h),
                    (mw64 as nat) == (max_w as nat),
                    (mh64 as nat) == (max_h as nat),
                    (nw64 as nat) == (native_w as nat),
                    (nh64 as nat) == (native_h as nat),
                    (mw64 as nat) * (nh64 as nat) <= (mh64 as nat) * (nw64 as nat);
        }
        let raw_h64: u64 = (nh64 * mw64 + (nw64 / 2)) / nw64;
        let max_allowed_h64: u64 = if mh64 <= nh64 { mh64 } else { nh64 };
        let clamped_h64: u64 = if raw_h64 == 0 {
            1u64
        } else if raw_h64 > max_allowed_h64 {
            max_allowed_h64
        } else {
            raw_h64
        };
        Ok((max_w, clamped_h64 as u32))
    } else {
        proof {
            assert(max_h < native_h) by (nonlinear_arith)
                requires
                    native_w >= 1,
                    native_h >= 1,
                    max_w >= 1,
                    max_h >= 1,
                    !(native_w <= max_w && native_h <= max_h),
                    (mw64 as nat) == (max_w as nat),
                    (mh64 as nat) == (max_h as nat),
                    (nw64 as nat) == (native_w as nat),
                    (nh64 as nat) == (native_h as nat),
                    (mw64 as nat) * (nh64 as nat) > (mh64 as nat) * (nw64 as nat);
        }
        let raw_w64: u64 = (nw64 * mh64 + (nh64 / 2)) / nh64;
        let max_allowed_w64: u64 = if mw64 <= nw64 { mw64 } else { nw64 };
        let clamped_w64: u64 = if raw_w64 == 0 {
            1u64
        } else if raw_w64 > max_allowed_w64 {
            max_allowed_w64
        } else {
            raw_w64
        };
        Ok((clamped_w64 as u32, max_h))
    }
}

/// Convenience wrapper fitting `(native_w, native_h)` into the standard coordinate-safe
/// `(MAX_CAPTURE_W = 1280, MAX_CAPTURE_H = 896)` bounding box.
pub fn fit_standard_capture_dimensions(
    native_w: u32,
    native_h: u32,
) -> (res: Result<(u32, u32), CompactionKernelError>)
    ensures
        (native_w == 0 || native_h == 0) ==>
            res == Err::<(u32, u32), CompactionKernelError>(CompactionKernelError::ZeroDimension),
        (native_w >= 1 && native_h >= 1) ==> {
            &&& res.is_ok()
            &&& {
                let (cap_w, cap_h) = res.unwrap();
                &&& 1 <= cap_w && cap_w <= MAX_CAPTURE_W
                &&& 1 <= cap_h && cap_h <= MAX_CAPTURE_H
                &&& cap_w <= native_w && cap_h <= native_h
            }
        },
{
    fit_capture_dimensions(native_w, native_h, MAX_CAPTURE_W, MAX_CAPTURE_H)
}

/// Project a model-visible screenshot coordinate `(model_x, model_y)` in `[0..cap_w) x [0..cap_h)`
/// back onto native physical display coordinates `(nat_x, nat_y)` in `[0..native_w) x [0..native_h)`:
/// - **Zero Integer Overflow**: widened `u64` arithmetic fits `u32::MAX * u32::MAX < u64::MAX`,
/// - **Strict Screen/Array In-Bounds Safety**: `nat_x < native_w && nat_y < native_h`,
/// - **Coordinate Monotonicity**: `x1 <= x2 ==> nat_x1 <= nat_x2` and `y1 <= y2 ==> nat_y1 <= nat_y2`.
pub fn map_model_point_to_native(
    model_x: u32,
    model_y: u32,
    cap_w: u32,
    cap_h: u32,
    native_w: u32,
    native_h: u32,
) -> (res: Result<(u32, u32), CompactionKernelError>)
    ensures
        (cap_w == 0 || cap_h == 0 || native_w == 0 || native_h == 0) ==>
            res == Err::<(u32, u32), CompactionKernelError>(CompactionKernelError::ZeroDimension),
        (cap_w >= 1
            && cap_h >= 1
            && native_w >= 1
            && native_h >= 1
            && (model_x >= cap_w || model_y >= cap_h)) ==>
            res == Err::<(u32, u32), CompactionKernelError>(
                CompactionKernelError::CoordinateOutOfBounds,
            ),
        (cap_w >= 1
            && cap_h >= 1
            && native_w >= 1
            && native_h >= 1
            && model_x < cap_w
            && model_y < cap_h) ==> {
            &&& res.is_ok()
            &&& {
                let (nat_x, nat_y) = res.unwrap();
                &&& nat_x < native_w
                &&& nat_y < native_h
                &&& (nat_x as nat) == project_coord_1d_spec(
                    model_x as nat,
                    cap_w as nat,
                    native_w as nat,
                )
                &&& (nat_y as nat) == project_coord_1d_spec(
                    model_y as nat,
                    cap_h as nat,
                    native_h as nat,
                )
                &&& (cap_w == native_w ==> nat_x == model_x)
                &&& (cap_h == native_h ==> nat_y == model_y)
            }
        },
{
    if cap_w == 0 || cap_h == 0 || native_w == 0 || native_h == 0 {
        return Err(CompactionKernelError::ZeroDimension);
    }
    if model_x >= cap_w || model_y >= cap_h {
        return Err(CompactionKernelError::CoordinateOutOfBounds);
    }

    proof {
        assert((model_x as nat) * (native_w as nat) <= (u64::MAX as nat)) by (nonlinear_arith)
            requires
                (model_x as nat) <= (u32::MAX as nat),
                (native_w as nat) <= (u32::MAX as nat);
        assert((model_y as nat) * (native_h as nat) <= (u64::MAX as nat)) by (nonlinear_arith)
            requires
                (model_y as nat) <= (u32::MAX as nat),
                (native_h as nat) <= (u32::MAX as nat);
        lemma_project_coord_in_bounds(model_x as nat, cap_w as nat, native_w as nat);
        lemma_project_coord_in_bounds(model_y as nat, cap_h as nat, native_h as nat);
        if cap_w == native_w {
            lemma_project_coord_identity(model_x as nat, cap_w as nat);
        }
        if cap_h == native_h {
            lemma_project_coord_identity(model_y as nat, cap_h as nat);
        }
    }

    let nat_x64: u64 = ((model_x as u64) * (native_w as u64)) / (cap_w as u64);
    let nat_y64: u64 = ((model_y as u64) * (native_h as u64)) / (cap_h as u64);

    Ok((nat_x64 as u32, nat_y64 as u32))
}

// ============================================================================
// Verified Bounded Ring-Buffer Slot Index Primitive (Zero Wrap/Overflow)
// ============================================================================

/// Pure mathematical specification of ring-buffer physical slot index `(head + logical_idx) mod capacity`.
pub open spec fn ring_slot_index_spec(head: int, capacity: int, logical_idx: int) -> int {
    if capacity <= 0 {
        0
    } else {
        (head + logical_idx) % capacity
    }
}

/// Compute physical ring-buffer slot index `(head + logical_idx) mod capacity` in `O(1)` time
/// using subtraction-before-addition (`capacity - head`) so `usize` addition NEVER overflows
/// even when `capacity == usize::MAX`!
pub fn ring_slot_index(
    head: usize,
    len: usize,
    capacity: usize,
    logical_idx: usize,
) -> (res: usize)
    requires
        capacity > 0,
        head < capacity,
        len <= capacity,
        logical_idx < len,
    ensures
        res < capacity,
        (res as int) == ring_slot_index_spec(head as int, capacity as int, logical_idx as int),
        logical_idx < capacity - head ==> res == head + logical_idx,
        logical_idx >= capacity - head ==> res == logical_idx - (capacity - head),
{
    let _ = len;
    let rem_to_wrap: usize = capacity - head;
    if logical_idx < rem_to_wrap {
        let slot: usize = head + logical_idx;
        proof {
            let s: int = (head as int) + (logical_idx as int);
            let cap: int = capacity as int;
            assert(0 <= s && s < cap);
            assert(s % cap == s) by (nonlinear_arith)
                requires
                    cap > 0,
                    0 <= s,
                    s < cap;
        }
        slot
    } else {
        let slot: usize = logical_idx - rem_to_wrap;
        proof {
            let s: int = (head as int) + (logical_idx as int);
            let cap: int = capacity as int;
            assert((slot as int) == s - cap);
            assert(cap <= s && s < 2 * cap);
            assert(s % cap == s - cap) by (nonlinear_arith)
                requires
                    cap > 0,
                    cap <= s,
                    s < 2 * cap;
        }
        slot
    }
}

/// Checked runtime wrapper around [`ring_slot_index`] validating ring-buffer bounds.
pub fn checked_ring_slot_index(
    head: usize,
    len: usize,
    capacity: usize,
    logical_idx: usize,
) -> (res: Result<usize, CompactionKernelError>)
    ensures
        capacity == 0 ==>
            res == Err::<usize, CompactionKernelError>(CompactionKernelError::ZeroDimension),
        (capacity > 0 && (head >= capacity || len > capacity || logical_idx >= len)) ==>
            res == Err::<usize, CompactionKernelError>(
                CompactionKernelError::RingIndexOutOfBounds,
            ),
        (capacity > 0 && head < capacity && len <= capacity && logical_idx < len) ==> (
            res.is_ok()
            && res.unwrap() < capacity
            && (res.unwrap() as int) == ring_slot_index_spec(
                head as int,
                capacity as int,
                logical_idx as int,
            )
        ),
{
    if capacity == 0 {
        return Err(CompactionKernelError::ZeroDimension);
    }
    if head >= capacity || len > capacity || logical_idx >= len {
        return Err(CompactionKernelError::RingIndexOutOfBounds);
    }
    Ok(ring_slot_index(head, len, capacity, logical_idx))
}

/// **Ring-Buffer Slot Injectivity Lemma**:
/// Distinct valid logical indices `idx1 != idx2` (`idx1 < len, idx2 < len <= capacity`) always
/// map to distinct physical ring-buffer slots (zero aliasing/collision).
pub proof fn lemma_ring_slot_index_injective(
    head: int,
    len: int,
    capacity: int,
    idx1: int,
    idx2: int,
)
    requires
        capacity > 0,
        0 <= head < capacity,
        0 <= len <= capacity,
        0 <= idx1 < len,
        0 <= idx2 < len,
        idx1 != idx2,
    ensures
        ring_slot_index_spec(head, capacity, idx1) != ring_slot_index_spec(head, capacity, idx2),
{
    let s1: int = head + idx1;
    let s2: int = head + idx2;
    if s1 < capacity {
        assert(s1 % capacity == s1) by (nonlinear_arith)
            requires
                capacity > 0,
                0 <= s1,
                s1 < capacity;
    } else {
        assert(s1 % capacity == s1 - capacity) by (nonlinear_arith)
            requires
                capacity > 0,
                capacity <= s1,
                s1 < 2 * capacity;
    }
    if s2 < capacity {
        assert(s2 % capacity == s2) by (nonlinear_arith)
            requires
                capacity > 0,
                0 <= s2,
                s2 < capacity;
    } else {
        assert(s2 % capacity == s2 - capacity) by (nonlinear_arith)
            requires
                capacity > 0,
                capacity <= s2,
                s2 < 2 * capacity;
    }
}

} // verus!
