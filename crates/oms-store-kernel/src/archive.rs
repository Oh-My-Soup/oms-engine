use vstd::prelude::*;

use crate::types::StoreKernelError;

verus! {

/// Maximum allowed lexical path depth for archive entries (aligned with `oms-platform-fs-safe`).
pub const MAX_DEPTH: usize = 64;

/// Maximum allowed byte length for any single archive path component.
pub const MAX_COMPONENT_LEN: usize = 255;

/// 55-bit prime modulus (`2^55 - 55`) so `h * 257 + 256` strictly fits in `u64` with zero overflow.
pub const NORM_HASH_MOD: u64 = 36_028_797_018_963_913u64;

/// Rolling base (`257`, prime > 256) for overflow-free normalized component/path hashing.
pub const NORM_HASH_BASE: u64 = 257u64;

/// Pure spec ASCII lowercase conversion (`'A'..='Z'` -> `'a'..='z'`).
pub open spec fn ascii_lower_spec(b: u8) -> u8 {
    if b'A' <= b && b <= b'Z' {
        (b + 32) as u8
    } else {
        b
    }
}

/// Verified executable ASCII lowercase conversion.
pub fn ascii_lower(b: u8) -> (res: u8)
    ensures
        res == ascii_lower_spec(b),
{
    if b'A' <= b && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

/// Pure spec recursive polynomial hash over ASCII-lowercased bytes of `comp[0..len]`.
pub open spec fn component_norm_id_prefix_spec(comp: Seq<u8>, len: nat) -> u64
    decreases len,
{
    if len == 0 || len > comp.len() {
        1u64
    } else {
        let prev = component_norm_id_prefix_spec(comp, (len - 1) as nat);
        let b = ascii_lower_spec(comp[(len - 1) as int]);
        (((prev as int) * (NORM_HASH_BASE as int) + (b as int) + 1) % (NORM_HASH_MOD as int)) as u64
    }
}

/// Pure spec deterministic ASCII-case-insensitive component ID (for matching `reserved_ids`).
pub open spec fn component_norm_id_spec(comp: Seq<u8>) -> u64 {
    component_norm_id_prefix_spec(comp, comp.len())
}

/// Proof helper: `component_norm_id_prefix_spec` always returns a value `< NORM_HASH_MOD`.
proof fn lemma_component_norm_id_prefix_bounded(comp: Seq<u8>, len: nat)
    ensures
        component_norm_id_prefix_spec(comp, len) < NORM_HASH_MOD,
    decreases len,
{
    if len > 0 && len <= comp.len() {
        lemma_component_norm_id_prefix_bounded(comp, (len - 1) as nat);
    }
}

/// Verified executable deterministic ASCII-case-insensitive component ID.
pub fn component_norm_id(comp: &[u8]) -> (res: u64)
    ensures
        res == component_norm_id_spec(comp@),
        res < NORM_HASH_MOD,
{
    let mut h: u64 = 1;
    let mut i: usize = 0;
    while i < comp.len()
        invariant
            0 <= i <= comp.len(),
            h == component_norm_id_prefix_spec(comp@, i as nat),
            h < NORM_HASH_MOD,
        decreases comp.len() - i,
    {
        let b = ascii_lower(comp[i]);
        // `h < NORM_HASH_MOD` implies `h * 257 + b + 1 < 9.3e18 < u64::MAX` (zero overflow!)
        assert((h as int) * (NORM_HASH_BASE as int) + (b as int) + 1 <= (u64::MAX as int));
        h = (h * NORM_HASH_BASE + (b as u64) + 1) % NORM_HASH_MOD;
        i = i + 1;
    }
    h
}

/// Verified executable deterministic ASCII-case-insensitive path hash across all components
/// (separating components by `0u8`, which is forbidden inside any valid component).
pub fn normalized_path_hash(comps: &[Vec<u8>]) -> (res: u64)
    ensures
        res < NORM_HASH_MOD,
{
    let mut h: u64 = 1;
    let mut c: usize = 0;
    while c < comps.len()
        invariant
            0 <= c <= comps.len(),
            h < NORM_HASH_MOD,
        decreases comps.len() - c,
    {
        let comp = &comps[c];
        let mut i: usize = 0;
        while i < comp.len()
            invariant
                0 <= i <= comp.len(),
                h < NORM_HASH_MOD,
            decreases comp.len() - i,
        {
            let b = ascii_lower(comp[i]);
            assert((h as int) * (NORM_HASH_BASE as int) + (b as int) + 1 <= (u64::MAX as int));
            h = (h * NORM_HASH_BASE + (b as u64) + 1) % NORM_HASH_MOD;
            i = i + 1;
        }
        // Component boundary separator (distinct from byte values + 1 since we add 0 here? No: use `256`?
        // Actually add 0 + 257? Wait: `b` in 0..=255 gives `b + 1` in 1..=256, so separator `0` is disjoint!
        // `h * 257 + 0` is strictly `< u64::MAX`.)
        assert((h as int) * (NORM_HASH_BASE as int) <= (u64::MAX as int));
        h = (h * NORM_HASH_BASE) % NORM_HASH_MOD;
        c = c + 1;
    }
    h
}

/// Pure spec predicate for built-in host/store reserved metadata component names (RFC-0001 §5.3, R22):
/// rejects `.git`, `.oms`, and any `.oms-*` metadata prefix (ASCII case-insensitive).
pub open spec fn is_builtin_reserved_name_spec(comp: Seq<u8>) -> bool {
    let is_dot_git = comp.len() == 4
        && ascii_lower_spec(comp[0]) == b'.'
        && ascii_lower_spec(comp[1]) == b'g'
        && ascii_lower_spec(comp[2]) == b'i'
        && ascii_lower_spec(comp[3]) == b't';
    let is_dot_oms = comp.len() == 4
        && ascii_lower_spec(comp[0]) == b'.'
        && ascii_lower_spec(comp[1]) == b'o'
        && ascii_lower_spec(comp[2]) == b'm'
        && ascii_lower_spec(comp[3]) == b's';
    let is_dot_oms_dash = comp.len() >= 5
        && ascii_lower_spec(comp[0]) == b'.'
        && ascii_lower_spec(comp[1]) == b'o'
        && ascii_lower_spec(comp[2]) == b'm'
        && ascii_lower_spec(comp[3]) == b's'
        && ascii_lower_spec(comp[4]) == b'-';
    is_dot_git || is_dot_oms || is_dot_oms_dash
}

/// Verified executable check for built-in reserved metadata component names.
pub fn is_builtin_reserved_name(comp: &[u8]) -> (res: bool)
    ensures
        res == is_builtin_reserved_name_spec(comp@),
{
    if comp.len() == 4 {
        let c0 = ascii_lower(comp[0]);
        let c1 = ascii_lower(comp[1]);
        let c2 = ascii_lower(comp[2]);
        let c3 = ascii_lower(comp[3]);
        if c0 == b'.' && c1 == b'g' && c2 == b'i' && c3 == b't' {
            return true;
        }
        if c0 == b'.' && c1 == b'o' && c2 == b'm' && c3 == b's' {
            return true;
        }
        return false;
    }
    if comp.len() >= 5 {
        let c0 = ascii_lower(comp[0]);
        let c1 = ascii_lower(comp[1]);
        let c2 = ascii_lower(comp[2]);
        let c3 = ascii_lower(comp[3]);
        let c4 = ascii_lower(comp[4]);
        return c0 == b'.' && c1 == b'o' && c2 == b'm' && c3 == b's' && c4 == b'-';
    }
    false
}

/// Pure spec predicate for a single lexically contained, non-reserved archive path component.
pub open spec fn component_valid_spec(comp: Seq<u8>, reserved_ids: Seq<u64>) -> bool {
    &&& 1 <= comp.len() <= MAX_COMPONENT_LEN
    &&& !(comp =~= seq![b'.'])
    &&& !(comp =~= seq![b'.', b'.'])
    &&& comp[0] != b'/'
    &&& comp[0] != b'\\'
    &&& (forall|j: int|
        0 <= j < comp.len() ==> (
            #[trigger] comp[j] != b'/'
            && comp[j] != b'\\'
            && comp[j] != 0u8
        ))
    &&& !is_builtin_reserved_name_spec(comp)
    &&& (forall|r: int|
        0 <= r < reserved_ids.len() ==> component_norm_id_spec(comp) != #[trigger] reserved_ids[r])
}

/// Pure spec predicate for a complete lexically contained relative archive path.
pub open spec fn path_components_valid_spec(comps: Seq<Vec<u8>>, reserved_ids: Seq<u64>) -> bool {
    &&& 1 <= comps.len() <= MAX_DEPTH
    &&& (forall|i: int| 0 <= i < comps.len() ==> component_valid_spec(#[trigger] comps[i]@, reserved_ids))
}

/// Verified check for a single archive path component.
fn validate_single_component(comp: &[u8], reserved_ids: &[u64]) -> (res: Result<(), StoreKernelError>)
    ensures
        res.is_ok() <==> component_valid_spec(comp@, reserved_ids@),
{
    if comp.len() == 0 {
        return Err(StoreKernelError::EmptyComponent);
    }
    if comp.len() > MAX_COMPONENT_LEN {
        return Err(StoreKernelError::ComponentTooLong);
    }
    if comp.len() == 1 && comp[0] == b'.' {
        assert(comp@ =~= seq![b'.']);
        return Err(StoreKernelError::DotComponent);
    }
    if comp.len() == 2 && comp[0] == b'.' && comp[1] == b'.' {
        assert(comp@ =~= seq![b'.', b'.']);
        return Err(StoreKernelError::DotComponent);
    }

    let mut j: usize = 0;
    while j < comp.len()
        invariant
            1 <= comp.len() <= MAX_COMPONENT_LEN,
            0 <= j <= comp.len(),
            forall|k: int|
                0 <= k < j ==> (
                    #[trigger] comp@[k] != b'/'
                    && comp@[k] != b'\\'
                    && comp@[k] != 0u8
                ),
        decreases comp.len() - j,
    {
        let b = comp[j];
        if b == b'/' || b == b'\\' || b == 0u8 {
            return Err(StoreKernelError::ForbiddenPathByte);
        }
        j = j + 1;
    }

    if is_builtin_reserved_name(comp) {
        return Err(StoreKernelError::ReservedPathName);
    }

    let comp_id = component_norm_id(comp);
    let mut r: usize = 0;
    while r < reserved_ids.len()
        invariant
            comp_id == component_norm_id_spec(comp@),
            0 <= r <= reserved_ids.len(),
            forall|k: int| 0 <= k < r ==> comp_id != #[trigger] reserved_ids@[k],
        decreases reserved_ids.len() - r,
    {
        if reserved_ids[r] == comp_id {
            return Err(StoreKernelError::ReservedPathName);
        }
        r = r + 1;
    }

    proof {
        assert(comp@[0] != b'/' && comp@[0] != b'\\');
        if comp@ =~= seq![b'.'] {
            assert(comp@.len() == 1 && comp@[0] == b'.');
        }
        if comp@ =~= seq![b'.', b'.'] {
            assert(comp@.len() == 2 && comp@[0] == b'.' && comp@[1] == b'.');
        }
    }

    Ok(())
}

/// Verified lexical archive relative path validator (RFC-0001 §3.2, §5.3, R22, B5).
///
/// Proves exact soundness and completeness (`res.is_ok() <==> path_components_valid_spec`):
/// every accepted path satisfies `1 <= comps.len() <= MAX_DEPTH`, every component is non-empty
/// (`<= MAX_COMPONENT_LEN`), contains no `.`, `..`, `/`, `\`, `\0`, no leading slash, no built-in
/// reserved metadata name (`.git`, `.oms`, `.oms-*`), and no caller-provided `reserved_ids`.
pub fn validate_relative_components(
    comps: &[Vec<u8>],
    reserved_ids: &[u64],
) -> (res: Result<(), StoreKernelError>)
    ensures
        res.is_ok() <==> path_components_valid_spec(comps@, reserved_ids@),
{
    if comps.len() == 0 {
        return Err(StoreKernelError::EmptyPath);
    }
    if comps.len() > MAX_DEPTH {
        return Err(StoreKernelError::PathDepthExceeded);
    }

    let mut i: usize = 0;
    while i < comps.len()
        invariant
            1 <= comps.len() <= MAX_DEPTH,
            0 <= i <= comps.len(),
            forall|k: int| 0 <= k < i ==> component_valid_spec(#[trigger] comps@[k]@, reserved_ids@),
        decreases comps.len() - i,
    {
        match validate_single_component(&comps[i], reserved_ids) {
            Ok(()) => {}
            Err(e) => {
                assert(!component_valid_spec(comps@[i as int]@, reserved_ids@));
                return Err(e);
            }
        }
        i = i + 1;
    }

    Ok(())
}

/// Verified bounded archive extraction budget & normalized duplicate path tracker (RFC-0001 R22, B5).
///
/// Guarantees:
/// - `seen_entries <= max_entries` (checked non-overflowing count),
/// - `seen_bytes <= max_total_bytes` (checked non-overflowing byte accumulation),
/// - All recorded normalized path hashes are pairwise distinct (rejecting case/normalization duplicates).
#[derive(Debug, Clone)]
pub struct ArchiveBudget {
    pub max_entries: u64,
    pub max_total_bytes: u64,
    pub seen_entries: u64,
    pub seen_bytes: u64,
    seen_norm_hashes: Vec<u64>,
}

impl ArchiveBudget {
    pub closed spec fn seen_hashes_spec(&self) -> Seq<u64> {
        self.seen_norm_hashes@
    }

    pub closed spec fn max_entries_spec(&self) -> u64 {
        self.max_entries
    }

    pub closed spec fn max_total_bytes_spec(&self) -> u64 {
        self.max_total_bytes
    }

    pub closed spec fn seen_entries_spec(&self) -> u64 {
        self.seen_entries
    }

    pub closed spec fn seen_bytes_spec(&self) -> u64 {
        self.seen_bytes
    }

    pub open spec fn contains_hash_spec(&self, norm_hash: u64) -> bool {
        exists|i: int| 0 <= i < self.seen_hashes_spec().len() && self.seen_hashes_spec()[i] == norm_hash
    }

    /// Inductive invariant preserved by `new`, `record_entry`, and `admit_entry`.
    pub open spec fn well_formed(&self) -> bool {
        &&& self.seen_entries_spec() <= self.max_entries_spec()
        &&& self.seen_bytes_spec() <= self.max_total_bytes_spec()
        &&& self.seen_hashes_spec().len() == self.seen_entries_spec() as nat
        &&& (forall|i: int, j: int|
            0 <= i < j < self.seen_hashes_spec().len()
                ==> self.seen_hashes_spec()[i] != self.seen_hashes_spec()[j])
    }

    /// Construct a fresh archive budget with configured `max_entries` and `max_total_bytes`.
    pub fn new(max_entries: u64, max_total_bytes: u64) -> (res: Self)
        ensures
            res.well_formed(),
            res.max_entries_spec() == max_entries,
            res.max_total_bytes_spec() == max_total_bytes,
            res.seen_entries_spec() == 0,
            res.seen_bytes_spec() == 0,
            res.seen_hashes_spec() =~= Seq::<u64>::empty(),
    {
        ArchiveBudget {
            max_entries,
            max_total_bytes,
            seen_entries: 0,
            seen_bytes: 0,
            seen_norm_hashes: Vec::new(),
        }
    }

    pub fn seen_entries_count(&self) -> (res: u64)
        ensures
            res == self.seen_entries_spec(),
    {
        self.seen_entries
    }

    pub fn seen_bytes_count(&self) -> (res: u64)
        ensures
            res == self.seen_bytes_spec(),
    {
        self.seen_bytes
    }

    pub fn remaining_entries(&self) -> (res: u64)
        requires
            self.well_formed(),
        ensures
            res == self.max_entries_spec() - self.seen_entries_spec(),
    {
        self.max_entries - self.seen_entries
    }

    pub fn remaining_bytes(&self) -> (res: u64)
        requires
            self.well_formed(),
        ensures
            res == self.max_total_bytes_spec() - self.seen_bytes_spec(),
    {
        self.max_total_bytes - self.seen_bytes
    }

    pub fn contains_norm_hash(&self, norm_hash: u64) -> (res: bool)
        ensures
            res == self.contains_hash_spec(norm_hash),
    {
        let mut i: usize = 0;
        while i < self.seen_norm_hashes.len()
            invariant
                0 <= i <= self.seen_norm_hashes.len(),
                forall|k: int| 0 <= k < i ==> self.seen_norm_hashes@[k] != norm_hash,
            decreases self.seen_norm_hashes.len() - i,
        {
            if self.seen_norm_hashes[i] == norm_hash {
                assert(self.seen_hashes_spec()[i as int] == norm_hash);
                return true;
            }
            i = i + 1;
        }
        false
    }

    /// Checked accumulation of one archive entry (`entry_bytes`, `norm_hash`).
    ///
    /// Rejects duplicate `norm_hash`, entry count overflow/limit, or total byte overflow/limit
    /// without mutating state.
    pub fn record_entry(
        &mut self,
        entry_bytes: u64,
        norm_hash: u64,
    ) -> (res: Result<(), StoreKernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).max_entries_spec() == old(self).max_entries_spec(),
            final(self).max_total_bytes_spec() == old(self).max_total_bytes_spec(),
            res.is_err() ==> (
                final(self).seen_entries_spec() == old(self).seen_entries_spec()
                && final(self).seen_bytes_spec() == old(self).seen_bytes_spec()
                && final(self).seen_hashes_spec() =~= old(self).seen_hashes_spec()
            ),
            old(self).contains_hash_spec(norm_hash) ==> (
                res == Err::<(), StoreKernelError>(StoreKernelError::DuplicateNormalizedPath)
            ),
            (!old(self).contains_hash_spec(norm_hash) && old(self).seen_entries_spec() == old(self).max_entries_spec()) ==> (
                res == Err::<(), StoreKernelError>(StoreKernelError::ArchiveEntryLimitExceeded)
            ),
            (!old(self).contains_hash_spec(norm_hash)
                && old(self).seen_entries_spec() < old(self).max_entries_spec()
                && (old(self).seen_bytes_spec() as int) + (entry_bytes as int) > (old(self).max_total_bytes_spec() as int)) ==> (
                res == Err::<(), StoreKernelError>(StoreKernelError::ArchiveByteBudgetExceeded)
            ),
            (!old(self).contains_hash_spec(norm_hash)
                && old(self).seen_entries_spec() < old(self).max_entries_spec()
                && (old(self).seen_bytes_spec() as int) + (entry_bytes as int) <= (old(self).max_total_bytes_spec() as int)) ==> (
                res.is_ok()
                && final(self).seen_entries_spec() == old(self).seen_entries_spec() + 1
                && final(self).seen_bytes_spec() == old(self).seen_bytes_spec() + entry_bytes
                && final(self).seen_hashes_spec() =~= old(self).seen_hashes_spec().push(norm_hash)
                && final(self).contains_hash_spec(norm_hash)
            ),
    {
        if self.contains_norm_hash(norm_hash) {
            return Err(StoreKernelError::DuplicateNormalizedPath);
        }
        if self.seen_entries >= self.max_entries {
            return Err(StoreKernelError::ArchiveEntryLimitExceeded);
        }
        let rem_bytes = self.max_total_bytes - self.seen_bytes;
        if entry_bytes > rem_bytes {
            return Err(StoreKernelError::ArchiveByteBudgetExceeded);
        }

        // Checked arithmetic: `seen_entries < max_entries <= u64::MAX`,
        // `entry_bytes <= max_total_bytes - seen_bytes` so `seen_bytes + entry_bytes <= max_total_bytes <= u64::MAX`.
        let ghost old_hashes = self.seen_norm_hashes@;
        self.seen_entries = self.seen_entries + 1;
        self.seen_bytes = self.seen_bytes + entry_bytes;
        self.seen_norm_hashes.push(norm_hash);

        proof {
            let new_hashes = self.seen_norm_hashes@;
            assert(new_hashes =~= old_hashes.push(norm_hash));
            assert(new_hashes[old_hashes.len() as int] == norm_hash);
            assert forall|i: int, j: int|
                0 <= i < j < new_hashes.len() implies new_hashes[i] != new_hashes[j]
            by {
                if j < old_hashes.len() {
                    assert(old_hashes[i] != old_hashes[j]);
                } else {
                    assert(j == old_hashes.len());
                    assert(new_hashes[j] == norm_hash);
                    assert(old_hashes[i] != norm_hash);
                }
            };
        }

        Ok(())
    }

    /// Combined atomic admission: validates lexical path containment FIRST, then checks and
    /// accumulates duplicate normalized hash, entry limit, and byte budget.
    pub fn admit_entry(
        &mut self,
        comps: &[Vec<u8>],
        reserved_ids: &[u64],
        entry_bytes: u64,
        norm_hash: u64,
    ) -> (res: Result<(), StoreKernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            !path_components_valid_spec(comps@, reserved_ids@) ==> (
                res.is_err()
                && final(self).seen_entries_spec() == old(self).seen_entries_spec()
                && final(self).seen_bytes_spec() == old(self).seen_bytes_spec()
                && final(self).seen_hashes_spec() =~= old(self).seen_hashes_spec()
            ),
            res.is_ok() ==> (
                path_components_valid_spec(comps@, reserved_ids@)
                && !old(self).contains_hash_spec(norm_hash)
                && final(self).seen_entries_spec() == old(self).seen_entries_spec() + 1
                && final(self).seen_bytes_spec() == old(self).seen_bytes_spec() + entry_bytes
                && final(self).seen_entries_spec() <= final(self).max_entries_spec()
                && final(self).seen_bytes_spec() <= final(self).max_total_bytes_spec()
            ),
    {
        match validate_relative_components(comps, reserved_ids) {
            Ok(()) => {}
            Err(e) => return Err(e),
        }
        self.record_entry(entry_bytes, norm_hash)
    }
}

} // verus!
