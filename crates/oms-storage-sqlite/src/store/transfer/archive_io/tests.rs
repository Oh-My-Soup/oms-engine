//! Adversarial fs-safe boundary regression tests for confined archive I/O.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use oms_sdk::SdkError;

use super::{read_archive_file_confined, write_archive_file_confined};

type UnitResult = Result<(), Box<dyn std::error::Error>>;

static NEXT_UNIT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

struct UnitTempDir(PathBuf);

impl UnitTempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let id = NEXT_UNIT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path).ok();
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for UnitTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0).ok();
    }
}

#[cfg(unix)]
fn unix_file_mode(path: &Path) -> Result<u32, std::io::Error> {
    use std::os::unix::fs::PermissionsExt;

    Ok(fs::symlink_metadata(path)?.permissions().mode() & 0o777)
}

#[test]
fn confined_archive_write_creates_missing_parents_overwrites_and_handles_reserved_ancestor()
-> UnitResult {
    let dir = UnitTempDir::new("oms-archive-io-confined");
    let dir = dir?;

    // Missing nested directories are created strictly handle-relative via `ConfinedRoot`.
    let nested_out = dir
        .path()
        .join("exports")
        .join("nested")
        .join("session.tar");
    let payload_v1 = b"archive-bytes-v1";
    write_archive_file_confined(&nested_out, payload_v1)?;
    assert_eq!(read_archive_file_confined(&nested_out)?, payload_v1);
    #[cfg(unix)]
    assert_eq!(unix_file_mode(&nested_out)?, 0o600);

    // Overwriting an existing archive replaces atomically and tightens Unix mode back to 0o600.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&nested_out, fs::Permissions::from_mode(0o644))?;
        assert_eq!(unix_file_mode(&nested_out)?, 0o644);
    }
    let payload_v2 = b"archive-bytes-v2-longer";
    write_archive_file_confined(&nested_out, payload_v2)?;
    assert_eq!(read_archive_file_confined(&nested_out)?, payload_v2);
    #[cfg(unix)]
    assert_eq!(unix_file_mode(&nested_out)?, 0o600);

    // Existing `.oms` ancestor directory remains supported while creating missing children below it
    // strictly handle-relative under the confined `.oms` directory handle.
    let existing_oms_dir = dir.path().join(".oms");
    fs::create_dir_all(&existing_oms_dir)?;
    let under_oms = existing_oms_dir.join("backups").join("session.tar.gz");
    write_archive_file_confined(&under_oms, payload_v2)?;
    assert_eq!(read_archive_file_confined(&under_oms)?, payload_v2);
    #[cfg(unix)]
    assert_eq!(unix_file_mode(&under_oms)?, 0o600);

    // Directory target and `..` traversal fail closed.
    let target_dir = dir.path().join("exports");
    assert!(matches!(
        write_archive_file_confined(&target_dir, payload_v1),
        Err(SdkError::InvalidArgument(_))
    ));
    let traversal = dir.path().join("exports").join("..").join("escape.tar");
    assert!(matches!(
        write_archive_file_confined(&traversal, payload_v1),
        Err(SdkError::InvalidArgument(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn confined_write_rejects_mid_call_ancestor_symlink_swap_without_touching_decoy() -> UnitResult {
    use std::os::unix::fs::symlink;

    use super::write_archive_file_confined_with_hook;

    let dir = UnitTempDir::new("oms-archive-io-midcall-swap")?;
    let victim = dir.path().join("victim");
    let moved_victim = dir.path().join("moved-victim");
    let victim_slot = victim.join("slot");
    let decoy = dir.path().join("decoy");
    let decoy_slot = decoy.join("slot");
    fs::create_dir_all(&victim_slot)?;
    fs::create_dir_all(&decoy_slot)?;

    // Swap `victim` to a symlink pointing at `decoy` immediately after `ConfinedRoot::open`
    // returns, simulating an adversary racing between root open and ancestor/file creation.
    let target = victim_slot.join("nested").join("session.tar");
    let mut swap_error: Option<std::io::Error> = None;
    let write_result = write_archive_file_confined_with_hook(&target, b"secret-archive", || {
        if let Err(error) =
            fs::rename(&victim, &moved_victim).and_then(|()| symlink(&decoy, &victim))
        {
            swap_error = Some(error);
        }
    });
    assert!(
        swap_error.is_none(),
        "test swap setup failed: {swap_error:?}"
    );
    assert!(
        matches!(write_result, Err(SdkError::CapabilityDenied(_))),
        "mid-call ancestor symlink swap must be rejected with CapabilityDenied, got {write_result:?}"
    );
    assert!(
        !decoy_slot.join("nested").exists(),
        "decoy directory must never have missing subdirectories or archives created inside it"
    );
    assert!(
        !moved_victim.join("slot").join("nested").exists(),
        "aborted write must not create directories inside the moved victim either"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn confined_root_write_stays_pinned_across_ancestor_rename_and_replacement() -> UnitResult {
    use std::os::unix::fs::symlink;

    use oms_platform_fs_safe::ConfinedRoot;

    use super::write_archive_under_confined_root;

    let dir = UnitTempDir::new("oms-archive-io-handle-pinned")?;

    // Case 1: Ancestor renamed away and replaced with a symlink to `decoy`.
    let victim_a = dir.path().join("victim-a");
    let moved_a = dir.path().join("moved-a");
    let slot_a = victim_a.join("slot");
    let decoy_a = dir.path().join("decoy-a");
    let decoy_slot_a = decoy_a.join("slot");
    fs::create_dir_all(&slot_a)?;
    fs::create_dir_all(&decoy_slot_a)?;

    let root_a = ConfinedRoot::open(&slot_a)?;
    fs::rename(&victim_a, &moved_a)?;
    symlink(&decoy_a, &victim_a)?;

    let payload_a = b"pinned-handle-payload-symlink-swap";
    let display_a = slot_a.join("nested").join("session.tar");
    write_archive_under_confined_root(&root_a, "nested/session.tar", payload_a, &display_a)
        .map_err(|error| error.into_sdk(&display_a))?;

    assert!(
        !decoy_slot_a.join("nested").exists(),
        "symlink-swapped decoy ancestor must remain completely untouched"
    );
    let written_a = moved_a.join("slot").join("nested").join("session.tar");
    assert_eq!(fs::read(&written_a)?, payload_a);
    assert_eq!(unix_file_mode(&written_a)?, 0o600);

    // Case 2: Ancestor renamed away and replaced with a brand-new real directory (no symlinks).
    let victim_b = dir.path().join("victim-b");
    let moved_b = dir.path().join("moved-b");
    let slot_b = victim_b.join("slot");
    fs::create_dir_all(&slot_b)?;

    let root_b = ConfinedRoot::open(&slot_b)?;
    fs::rename(&victim_b, &moved_b)?;
    fs::create_dir_all(&slot_b)?;

    let payload_b = b"pinned-handle-payload-dir-swap";
    let display_b = slot_b.join("nested").join("session.tar");
    write_archive_under_confined_root(&root_b, "nested/session.tar", payload_b, &display_b)
        .map_err(|error| error.into_sdk(&display_b))?;

    assert!(
        !slot_b.join("nested").exists(),
        "replacement directory at the old path must remain completely untouched"
    );
    let written_b = moved_b.join("slot").join("nested").join("session.tar");
    assert_eq!(fs::read(&written_b)?, payload_b);
    assert_eq!(unix_file_mode(&written_b)?, 0o600);

    // Case 3: Child subdirectory below the open `ConfinedRoot` swapped to a symlink before write.
    let sub_root_dir = dir.path().join("sub-root");
    let sub_child = sub_root_dir.join("child");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&sub_child)?;
    fs::create_dir_all(&outside)?;

    let root_c = ConfinedRoot::open(&sub_root_dir)?;
    fs::remove_dir(&sub_child)?;
    symlink(&outside, &sub_child)?;

    let display_c = sub_child.join("nested").join("session.tar");
    let err_c = write_archive_under_confined_root(
        &root_c,
        "child/nested/session.tar",
        b"escape",
        &display_c,
    )
    .map_err(|error| error.into_sdk(&display_c));
    assert!(
        matches!(err_c, Err(SdkError::CapabilityDenied(_))),
        "child symlink below open ConfinedRoot must fail closed with CapabilityDenied, got {err_c:?}"
    );
    assert!(
        !outside.join("nested").exists(),
        "outside target must never have subdirectories or archives created inside it"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn confined_archive_io_handles_traverse_only_ancestor_while_blocking_symlinks_below() -> UnitResult
{
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct RestoreDirMode(PathBuf);
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700)).ok();
        }
    }

    let dir = UnitTempDir::new("oms-archive-io-traverse-only")?;
    let traverse_only = dir.path().join("traverse-only");
    let work = traverse_only.join("work");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&work)?;
    fs::create_dir_all(&outside)?;

    let link_below = work.join("link-dir");
    symlink(&outside, &link_below)?;

    fs::set_permissions(&traverse_only, fs::Permissions::from_mode(0o111))?;
    let _restore = RestoreDirMode(traverse_only.clone());

    // Legitimate write beneath the execute-only ancestor succeeds handle-relatively with 0o600.
    let target = work.join("nested").join("session.tar");
    let payload = b"traverse-only-ancestor-payload";
    write_archive_file_confined(&target, payload)?;
    assert_eq!(read_archive_file_confined(&target)?, payload);
    assert_eq!(unix_file_mode(&target)?, 0o600);

    // Symlink below the execute-only ancestor is still rejected fail-closed without creating dirs.
    let escaped = link_below.join("new-sub").join("session.tar");
    assert!(matches!(
        write_archive_file_confined(&escaped, payload),
        Err(SdkError::CapabilityDenied(_))
    ));
    assert!(!outside.join("new-sub").exists());
    Ok(())
}
