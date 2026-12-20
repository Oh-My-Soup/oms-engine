use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

/// Verified half-open character/element slice bounds `[start, end)` for paged Beads memory
/// values, issue detail fields, and dependency tree output.
#[derive(Debug, Clone, Copy)]
pub struct PageBounds {
    pub start: usize,
    pub end: usize,
    pub has_more: bool,
}

impl PageBounds {
    /// Safe length (`end - start`, returning `0` if `end < start`).
    pub const fn page_len(self) -> (res: usize)
        ensures
            self.start <= self.end ==> res == self.end - self.start,
            self.start > self.end ==> res == 0,
    {
        if self.end >= self.start {
            self.end - self.start
        } else {
            0
        }
    }

    /// Next character offset when `has_more` is `true`, or `None` when the end has been reached.
    pub const fn next_offset(self) -> (res: Option<usize>)
        ensures
            self.has_more ==> res == Some(self.end),
            !self.has_more ==> res.is_none(),
    {
        if self.has_more {
            Some(self.end)
        } else {
            None
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for PageBounds {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for PageBounds {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.start == other.start && self.end == other.end && self.has_more == other.has_more
    }
}

impl Eq for PageBounds {}

/// Verified zero-panic, zero-overflow paging bounds computation for project memory and issue fields.
///
/// Proves:
/// - `start <= end <= total_len`
/// - `end - start <= max_chars`
/// - `has_more <==> end < total_len`
/// - `offset >= total_len ==> start == total_len && end == total_len && !has_more`
/// - Exact non-clamped slice length when `offset < total_len` without any `usize` overflow even
///   at `usize::MAX`.
pub fn compute_page_bounds(
    total_len: usize,
    offset: usize,
    max_chars: usize,
) -> (res: PageBounds)
    ensures
        res.start <= res.end,
        res.end <= total_len,
        res.end - res.start <= max_chars,
        res.has_more <==> (res.end < total_len),
        offset >= total_len ==> (
            res.start == total_len
            && res.end == total_len
            && !res.has_more
        ),
        offset < total_len ==> (
            res.start == offset
            && (
                ((total_len - offset) <= max_chars && res.end == total_len && !res.has_more)
                || ((total_len - offset) > max_chars
                    && res.end == offset + max_chars
                    && res.has_more)
            )
        ),
        (offset < total_len && max_chars > 0) ==> (
            res.end > offset
            && (total_len - res.end) < (total_len - offset)
        ),
{
    if offset >= total_len {
        PageBounds {
            start: total_len,
            end: total_len,
            has_more: false,
        }
    } else {
        let remaining = total_len - offset;
        let take = if remaining <= max_chars {
            remaining
        } else {
            max_chars
        };
        let end = offset + take;
        PageBounds {
            start: offset,
            end,
            has_more: end < total_len,
        }
    }
}

} // verus!
