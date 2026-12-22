//! How large the archive of a module may be, whatever store it comes from.

use oms_platform_fs_safe::ExtractLimits;

/// Largest compressed `.tar.gz` (256 MiB).
pub(crate) const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;

/// Limits for the content of an archive.
pub(crate) fn extract_limits() -> ExtractLimits {
    ExtractLimits {
        max_entries: 4096,
        max_file_bytes: 128 * 1024 * 1024,
        max_total_bytes: 256 * 1024 * 1024,
        max_path_depth: 32,
        max_path_bytes: 1024,
        allow_executable_files: true,
        extra_reserved_names: Vec::new(),
    }
}
