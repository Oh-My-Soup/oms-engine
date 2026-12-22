//! Project scopes, and the key under which grants of a scope are stored.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::path::Path;

use oms_contracts::{ContentDigest, ExecutionContextScope};
use oms_platform_user::{canonicalize, shell_path};

#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;

/// Deterministic helper constructing an [`ExecutionContextScope::Project`] from a project
/// root directory path (canonicalizing when present on disk, falling back to normalized path
/// string so virtual test paths remain deterministic).
///
/// On Windows neither the label nor the fingerprint has the `\\?\` prefix of a canonical path.
pub fn project_context_scope(project_path: impl AsRef<Path>) -> ExecutionContextScope {
    let raw = project_path.as_ref();
    let resolved = canonicalize(raw).unwrap_or_else(|_| shell_path(raw));
    let project_fingerprint = project_fingerprint(&resolved);
    let display = resolved.to_string_lossy().into_owned();
    ExecutionContextScope::Project {
        project_fingerprint,
        label: Some(display),
    }
}

/// Hash of the path as UTF-8. The replacement characters of a lossy conversion would give two
/// projects the same hash, so a path that is not valid Unicode is hashed as the system stores it,
/// after a byte that no UTF-8 text contains.
fn project_fingerprint(path: &Path) -> ContentDigest {
    const NOT_UNICODE: u8 = 0xff;
    if let Some(text) = path.to_str() {
        return ContentDigest::sha256_of(text.as_bytes());
    }
    let bytes: Vec<u8> = std::iter::once(NOT_UNICODE)
        .chain(system::name_bytes(path.as_os_str()))
        .collect();
    ContentDigest::sha256_of(&bytes)
}

/// Canonical unique key for an [`ExecutionContextScope`] used as the exact-match binding
/// key in `grants.sqlite`.
///
/// Note: For `ExecutionContextScope::Project`, identity is the cryptographic
/// `project_fingerprint` (the optional human-readable `label` is display metadata only).
pub fn execution_context_key(context: &ExecutionContextScope) -> String {
    match context {
        ExecutionContextScope::UserGlobal => "user_global".to_owned(),
        ExecutionContextScope::Profile { profile_id } => format!("profile:{profile_id}"),
        ExecutionContextScope::Project {
            project_fingerprint,
            ..
        } => format!("project:{}", project_fingerprint.as_hex()),
        ExecutionContextScope::Session {
            session_id,
            branch_id,
        } => format!("session:{}:{}", session_id.as_u64(), branch_id.as_u64()),
    }
}

#[cfg(test)]
mod tests {
    use std::{ffi::OsString, path::PathBuf};

    use super::*;

    /// Two names that a lossy conversion makes equal.
    fn names_that_are_not_unicode() -> [OsString; 2] {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            [vec![b'a', 0xfe], vec![b'a', 0xfd]].map(OsString::from_vec)
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            [[0x61, 0xd800], [0x61, 0xd801]].map(|units| OsString::from_wide(&units))
        }
    }

    #[test]
    fn a_fingerprint_belongs_to_one_path() {
        // Stored grants depend on this hash.
        assert_eq!(
            project_fingerprint(Path::new("/home/user/prój")),
            ContentDigest::sha256_of("/home/user/prój".as_bytes())
        );
        let [first, second] = names_that_are_not_unicode().map(PathBuf::from);
        assert_eq!(first.to_string_lossy(), second.to_string_lossy());
        assert_ne!(project_fingerprint(&first), project_fingerprint(&second));
    }
}
