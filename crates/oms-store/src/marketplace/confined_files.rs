//! Bounded reads, listings and lookups inside a legacy plugin directory.

use oms_platform_fs_safe::{ConfinedRoot, EntryKind};

use crate::{archive_limits::extract_limits, error::StoreError};

/// Maximum accepted size of any legacy JSON manifest or markdown asset (4 MiB).
const MAX_LEGACY_TEXT_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted size of a bundled helper file inside a legacy plugin (32 MiB).
pub(super) const MAX_LEGACY_BUNDLED_FILE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum directory entries scanned per directory inside a legacy plugin root.
const MAX_LEGACY_DIR_ENTRIES: usize = 4096;

/// How much content of one plugin may still be read. All of it is kept in memory until it is
/// packed, and the limit is the one of the packed module.
pub(super) struct ContentBudget {
    remaining_bytes: u64,
}

impl ContentBudget {
    pub(super) fn new() -> Self {
        Self {
            remaining_bytes: extract_limits().max_total_bytes,
        }
    }

    pub(super) fn charge(&mut self, bytes: usize, plugin_label: &str) -> Result<(), StoreError> {
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(bytes as u64)
            .ok_or_else(|| StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "the files of the plugin exceed the maximum total size ({} bytes)",
                    extract_limits().max_total_bytes
                ),
            })?;
        Ok(())
    }
}

pub(super) fn audit_confined_tree_no_symlinks(
    confined: &ConfinedRoot,
    label: &str,
) -> Result<(), StoreError> {
    let mut stack = vec![String::new()];
    while let Some(rel_dir) = stack.pop() {
        let listing = confined.list_dir_page_bounded(&rel_dir, MAX_LEGACY_DIR_ENTRIES)?;
        if listing.truncated {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: label.to_owned(),
                reason: format!(
                    "directory '{rel_dir}' exceeds maximum entry budget ({MAX_LEGACY_DIR_ENTRIES})"
                ),
            });
        }
        for entry in listing.entries {
            if entry.name == "node_modules" || entry.name == ".git" {
                continue;
            }
            let child = join_rel(&rel_dir, &entry.name);
            match entry.kind {
                EntryKind::Directory => stack.push(child),
                EntryKind::File => {}
                EntryKind::Symlink | EntryKind::Other => {
                    return Err(StoreError::MarketplaceQuarantineViolation {
                        plugin: label.to_owned(),
                        reason: format!(
                            "forbidden non-regular filesystem entry ({:?}) at '{child}' inside legacy plugin",
                            entry.kind
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

pub(super) fn join_rel(base: &str, child: &str) -> String {
    if base.is_empty() {
        child.to_owned()
    } else if child.is_empty() {
        base.to_owned()
    } else {
        format!("{base}/{child}")
    }
}

pub(super) fn file_exists_in_confined(
    confined: &ConfinedRoot,
    rel: &str,
) -> Result<bool, StoreError> {
    if rel.is_empty() {
        return Ok(false);
    }
    match confined.stat_entry(rel) {
        Ok(info) => match info.kind {
            EntryKind::File => Ok(true),
            EntryKind::Directory => Ok(false),
            EntryKind::Symlink | EntryKind::Other => {
                Err(StoreError::MarketplaceQuarantineViolation {
                    plugin: rel.to_owned(),
                    reason: format!("refusing symlink or special file at '{rel}'"),
                })
            }
        },
        Err(
            oms_platform_fs_safe::FsSafeError::NotFound { .. }
            | oms_platform_fs_safe::FsSafeError::NotADirectory { .. },
        ) => Ok(false),
        Err(oms_platform_fs_safe::FsSafeError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(false)
        }
        Err(
            oms_platform_fs_safe::FsSafeError::SymlinkBlocked { path }
            | oms_platform_fs_safe::FsSafeError::PathEscape { path }
            | oms_platform_fs_safe::FsSafeError::PathTraversal { path },
        ) => Err(StoreError::MarketplaceQuarantineViolation {
            plugin: rel.to_owned(),
            reason: format!("confined traversal blocked symlink/escape at '{path}'"),
        }),
        Err(other) => Err(StoreError::FsSafe(other)),
    }
}

pub(super) fn dir_exists_in_confined(
    confined: &ConfinedRoot,
    rel: &str,
) -> Result<bool, StoreError> {
    if rel.is_empty() {
        return Ok(true);
    }
    match confined.stat_entry(rel) {
        Ok(info) => match info.kind {
            EntryKind::Directory => Ok(true),
            EntryKind::File => Ok(false),
            EntryKind::Symlink | EntryKind::Other => {
                Err(StoreError::MarketplaceQuarantineViolation {
                    plugin: rel.to_owned(),
                    reason: format!("refusing symlink directory at '{rel}'"),
                })
            }
        },
        Err(
            oms_platform_fs_safe::FsSafeError::NotFound { .. }
            | oms_platform_fs_safe::FsSafeError::NotADirectory { .. },
        ) => Ok(false),
        Err(oms_platform_fs_safe::FsSafeError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(false)
        }
        Err(
            oms_platform_fs_safe::FsSafeError::SymlinkBlocked { path }
            | oms_platform_fs_safe::FsSafeError::PathEscape { path }
            | oms_platform_fs_safe::FsSafeError::PathTraversal { path },
        ) => Err(StoreError::MarketplaceQuarantineViolation {
            plugin: rel.to_owned(),
            reason: format!("confined traversal blocked symlink/escape at '{path}'"),
        }),
        Err(other) => Err(StoreError::FsSafe(other)),
    }
}

pub(super) fn find_first_existing_file(
    confined: &ConfinedRoot,
    candidates: &[&str],
) -> Result<Option<(String, Vec<u8>)>, StoreError> {
    for &rel in candidates {
        if file_exists_in_confined(confined, rel)? {
            let read = confined.read_file_bounded(rel, MAX_LEGACY_TEXT_FILE_BYTES)?;
            if read.truncated {
                return Err(StoreError::MarketplaceManifestInvalid(format!(
                    "file '{rel}' exceeds maximum allowed size ({MAX_LEGACY_TEXT_FILE_BYTES} bytes)"
                )));
            }
            return Ok(Some((rel.to_owned(), read.bytes)));
        }
    }
    Ok(None)
}

pub(super) fn read_confined_utf8(
    confined: &ConfinedRoot,
    rel: &str,
    plugin_label: &str,
) -> Result<String, StoreError> {
    let read = confined.read_file_bounded(rel, MAX_LEGACY_TEXT_FILE_BYTES)?;
    if read.truncated {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "asset '{rel}' exceeds maximum allowed size ({MAX_LEGACY_TEXT_FILE_BYTES} bytes)"
            ),
        });
    }
    String::from_utf8(read.bytes).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!(
            "asset '{rel}' in plugin '{plugin_label}' is not valid UTF-8: {error}"
        ))
    })
}

pub(super) fn list_confined_sorted(
    confined: &ConfinedRoot,
    rel_dir: &str,
    plugin_label: &str,
) -> Result<Vec<oms_platform_fs_safe::DirEntryInfo>, StoreError> {
    let listing = confined.list_dir_page_bounded(rel_dir, MAX_LEGACY_DIR_ENTRIES)?;
    if listing.truncated {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "directory '{rel_dir}' exceeds maximum entry budget ({MAX_LEGACY_DIR_ENTRIES})"
            ),
        });
    }
    let mut entries = listing.entries;
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(entries)
}
