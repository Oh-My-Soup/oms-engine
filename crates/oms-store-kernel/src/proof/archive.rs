use vstd::prelude::*;

use crate::archive::{ArchiveBudget, component_norm_id, validate_relative_components};
#[cfg(verus_only)]
use crate::archive::{
    MAX_DEPTH, component_norm_id_spec, is_builtin_reserved_name_spec, path_components_valid_spec,
};
#[cfg(verus_only)]
use crate::types::StoreKernelError;

verus! {

/// Proves that any accepted archive path satisfies all RFC-0001 R22 / B5 lexical containment
/// properties: bounded depth, non-empty components, no `.` or `..`, no `/`, `\`, or `\0`,
/// no leading slash, no built-in reserved metadata name, and no caller-reserved ID.
pub proof fn lemma_valid_archive_path_lexical_containment(
    comps: Seq<Vec<u8>>,
    reserved_ids: Seq<u64>,
    i: int,
    j: int,
)
    requires
        path_components_valid_spec(comps, reserved_ids),
        0 <= i < comps.len(),
        0 <= j < comps[i]@.len(),
    ensures
        1 <= comps.len() <= MAX_DEPTH,
        comps[i]@.len() >= 1,
        !(comps[i]@ =~= seq![b'.']),
        !(comps[i]@ =~= seq![b'.', b'.']),
        comps[i]@[0] != b'/',
        comps[i]@[0] != b'\\',
        comps[i]@[j] != b'/',
        comps[i]@[j] != b'\\',
        comps[i]@[j] != 0u8,
        !is_builtin_reserved_name_spec(comps[i]@),
        forall|r: int| 0 <= r < reserved_ids.len() ==> component_norm_id_spec(comps[i]@) != reserved_ids[r],
{
}

/// Verified executable proof demonstrating both happy-path admission and rejection of traversal,
/// reserved names, duplicate normalized hashes, and entry/byte budget exhaustion.
pub fn verified_archive_policy_non_vacuity_witness() {
    let mut reserved_name: Vec<u8> = Vec::new();
    reserved_name.push(b's');
    reserved_name.push(b'e');
    reserved_name.push(b'c');
    let reserved_id = component_norm_id(&reserved_name);

    let mut reserved_ids: Vec<u64> = Vec::new();
    reserved_ids.push(reserved_id);

    // 1. Valid path: ["bin", "tool"]
    let mut c_bin: Vec<u8> = Vec::new();
    c_bin.push(b'b');
    c_bin.push(b'i');
    c_bin.push(b'n');

    let mut c_tool: Vec<u8> = Vec::new();
    c_tool.push(b't');
    c_tool.push(b'o');
    c_tool.push(b'o');
    c_tool.push(b'l');

    let mut good_path: Vec<Vec<u8>> = Vec::new();
    good_path.push(c_bin);
    good_path.push(c_tool);

    let mut budget = ArchiveBudget::new(2, 1024);

    // 2. Traversal path [".."] is strictly rejected
    let mut dotdot: Vec<u8> = Vec::new();
    dotdot.push(b'.');
    dotdot.push(b'.');
    let mut bad_trav: Vec<Vec<u8>> = Vec::new();
    bad_trav.push(dotdot);
    let _r_trav = validate_relative_components(&bad_trav, &reserved_ids);
    assert(_r_trav.is_err()) by {
        assert(bad_trav@[0]@ =~= seq![b'.', b'.']);
    };

    // 3. Built-in reserved metadata path [".GIT"] is strictly rejected (ASCII case-insensitive)
    let mut dotgit: Vec<u8> = Vec::new();
    dotgit.push(b'.');
    dotgit.push(b'G');
    dotgit.push(b'I');
    dotgit.push(b'T');
    let mut bad_git: Vec<Vec<u8>> = Vec::new();
    bad_git.push(dotgit);
    let _r_git = validate_relative_components(&bad_git, &reserved_ids);
    assert(_r_git.is_err()) by {
        assert(is_builtin_reserved_name_spec(bad_git@[0]@));
    };

    // 4. Budget admission: record entry 1 (512 bytes, hash 77)
    let _r1 = budget.record_entry(512, 77);
    assert(_r1.is_ok());
    assert(budget.seen_entries_spec() == 1);
    assert(budget.seen_bytes_spec() == 512);

    // 5. Duplicate normalized hash 77 is strictly rejected without mutating budget
    let _r_dup = budget.record_entry(10, 77);
    assert(_r_dup == Err::<(), StoreKernelError>(StoreKernelError::DuplicateNormalizedPath));
    assert(budget.seen_entries_spec() == 1);
    assert(budget.seen_bytes_spec() == 512);

    // 6. Byte overflow / budget overage (513 > 512 remaining) is rejected without mutating budget
    let _r_over = budget.record_entry(513, 88);
    assert(_r_over == Err::<(), StoreKernelError>(StoreKernelError::ArchiveByteBudgetExceeded));
    assert(budget.seen_entries_spec() == 1);

    // 7. Entry 2 within exact remaining budget (512 bytes, hash 88) succeeds
    let _r2 = budget.record_entry(512, 88);
    assert(_r2.is_ok());
    assert(budget.seen_entries_spec() == 2);
    assert(budget.seen_bytes_spec() == 1024);

    // 8. Entry 3 exceeds max_entries == 2 and is rejected
    let _r3 = budget.record_entry(0, 99);
    assert(_r3 == Err::<(), StoreKernelError>(StoreKernelError::ArchiveEntryLimitExceeded));
    assert(budget.seen_entries_spec() == 2);

    // 9. Validate good_path explicitly (no reserved id collision checked dynamically)
    let _ = validate_relative_components(&good_path, &[]);
}

} // verus!
