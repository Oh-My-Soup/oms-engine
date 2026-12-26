//! Canonical project-scope fingerprinting, path canonicalization, and scope relocation
//! shared across `oms-store`, `oms-storage-sqlite`, and `oms-memory-local` (`CS-48`, `CS-85`).

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::path::{Component, Path, PathBuf};

use oms_contracts::{ContentDigest, ExecutionContextScope};
use oms_platform_user::{canonicalize, shell_path};
use oms_sdk::SdkError;

#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;

/// Deterministic helper constructing an [`ExecutionContextScope::Project`] from a project
/// root directory path (canonicalizing existing prefixes across Linux, macOS, and Windows,
/// and falling back deterministically for non-existent or non-UTF-8 paths).
///
/// On Windows neither the label nor the fingerprint has the `\\?\` prefix of a canonical path.
pub fn project_context_scope(project_path: impl AsRef<Path>) -> ExecutionContextScope {
    let raw = project_path.as_ref();
    let resolved = resolve_project_path(raw);
    let project_fingerprint = project_fingerprint(&resolved);
    let display = resolved.to_string_lossy().into_owned();
    ExecutionContextScope::Project {
        project_fingerprint,
        label: Some(display),
    }
}

/// Canonicalize a project root path string consistently with [`project_context_scope`] (`CS-48`).
///
/// Resolves relative paths against the current working directory first, resolves existing paths
/// via `oms_platform_user::canonicalize`, and normalizes non-existent targets (including bare
/// relative names and `..`/`.` segments) by walking components left-to-right while canonicalizing
/// every existing prefix.
pub fn canonicalize_project_root(raw: &str) -> Result<String, SdkError> {
    let raw_norm = normalize_raw_project_root(raw)?;
    // On Windows, a single leading `/` (without a drive letter or UNC `//` prefix) denotes a
    // portable virtual POSIX-style scope root (e.g. `/repos/old-workspace`); keep it portable
    // instead of joining it against the current Windows drive.
    #[cfg(windows)]
    if raw_norm.starts_with('/') && !raw_norm.starts_with("//") {
        return Ok(normalize_posix_virtual_path(&raw_norm));
    }
    let path = Path::new(&raw_norm);
    let abs_path = if path.is_relative() {
        let cwd = std::env::current_dir().map_err(|error| {
            SdkError::Internal(format!(
                "failed to resolve current directory for relative project root `{raw_norm}`: {error}"
            ))
        })?;
        shell_path(&cwd.join(path))
    } else {
        shell_path(path)
    };
    let resolved = canonicalize(&abs_path)
        .unwrap_or_else(|_| canonicalize_components_left_to_right(&abs_path));
    let text = resolved.to_str().ok_or_else(|| {
        SdkError::InvalidArgument(format!(
            "canonicalized project root `{}` is not valid UTF-8",
            resolved.display()
        ))
    })?;
    normalize_raw_project_root(text)
}

/// Trim whitespace, reject empty/NUL strings, and strip redundant trailing separators while
/// preserving filesystem roots (`/`, `\`) and Windows drive roots (`C:\`, `C:/`).
pub fn normalize_raw_project_root(raw: &str) -> Result<String, SdkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SdkError::InvalidArgument(
            "project root path must not be empty".to_owned(),
        ));
    }
    if trimmed.bytes().any(|byte| byte == 0) {
        return Err(SdkError::InvalidArgument(
            "project root path must not contain NUL bytes".to_owned(),
        ));
    }
    let stripped = trimmed.trim_end_matches(['/', '\\']);
    if stripped.is_empty() {
        Ok(if trimmed.starts_with('\\') {
            "\\".to_owned()
        } else {
            "/".to_owned()
        })
    } else if stripped.len() == 2
        && stripped.as_bytes().get(1) == Some(&b':')
        && stripped
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        && (trimmed.ends_with('/') || trimmed.ends_with('\\'))
    {
        let sep = if trimmed.ends_with('\\') { '\\' } else { '/' };
        Ok(format!("{stripped}{sep}"))
    } else {
        Ok(stripped.to_owned())
    }
}

/// Relocate a child path nested strictly below `old_root` onto `new_root`.
pub fn relocate_nested_path(lbl_norm: &str, old_root: &str, new_root: &str) -> Option<String> {
    let (sep, rel) = if old_root.ends_with(['/', '\\']) {
        let rest = lbl_norm.strip_prefix(old_root)?;
        if rest.is_empty() || rest.starts_with(['/', '\\']) {
            return None;
        }
        let old_sep = if old_root.ends_with('\\') { '\\' } else { '/' };
        (old_sep, rest)
    } else {
        let rest = lbl_norm.strip_prefix(old_root)?;
        let sep = rest.chars().next().filter(|&ch| ch == '/' || ch == '\\')?;
        let rel = rest.get(1..)?;
        if rel.is_empty() {
            return None;
        }
        (sep, rel)
    };

    if new_root.ends_with(['/', '\\']) {
        Some(format!("{new_root}{rel}"))
    } else {
        let join_sep = if new_root.contains('\\') && !new_root.contains('/') {
            '\\'
        } else if new_root.contains('/') && !new_root.contains('\\') {
            '/'
        } else {
            sep
        };
        Some(format!("{new_root}{join_sep}{rel}"))
    }
}

/// Relocate an [`ExecutionContextScope::Project`] matching `old_root` (exact or nested child)
/// onto `new_root`, verifying label authenticity against `project_fingerprint` so spoofed labels
/// can never hijack another tenant's project scope.
pub fn relocate_context_scope(
    scope: &ExecutionContextScope,
    old_root: &str,
    new_root: &str,
    old_exact_fp: &ContentDigest,
) -> Option<ExecutionContextScope> {
    let ExecutionContextScope::Project {
        project_fingerprint,
        label,
    } = scope
    else {
        return None;
    };

    if let Some(lbl) = label {
        if let Ok(lbl_norm) = normalize_raw_project_root(lbl) {
            // Bind label matching cryptographically to `project_fingerprint` so an untrusted
            // archive or session carrying a spoofed `label` can never hijack another tenant's
            // `project_fingerprint` on move.
            let verified_label = *project_fingerprint
                == ContentDigest::sha256_of(lbl_norm.as_bytes())
                || *project_fingerprint == ContentDigest::sha256_of(lbl.as_bytes());
            if verified_label {
                if lbl_norm == old_root {
                    return Some(ExecutionContextScope::Project {
                        project_fingerprint: ContentDigest::sha256_of(new_root.as_bytes()),
                        label: Some(new_root.to_owned()),
                    });
                }
                if let Some(relocated) = relocate_nested_path(&lbl_norm, old_root, new_root) {
                    return Some(ExecutionContextScope::Project {
                        project_fingerprint: ContentDigest::sha256_of(relocated.as_bytes()),
                        label: Some(relocated),
                    });
                }
            }
        }
    }

    if project_fingerprint == old_exact_fp {
        return Some(ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(new_root.as_bytes()),
            label: Some(new_root.to_owned()),
        });
    }

    None
}

fn resolve_project_path(raw: &Path) -> PathBuf {
    if let Some(text) = raw.to_str() {
        if let Ok(canonical) = canonicalize_project_root(text) {
            return PathBuf::from(canonical);
        }
    }
    if let Ok(canon) = canonicalize(raw) {
        return canon;
    }
    let abs_path = if raw.is_relative() {
        std::env::current_dir().map_or_else(|_| shell_path(raw), |cwd| shell_path(&cwd.join(raw)))
    } else {
        shell_path(raw)
    };
    canonicalize_components_left_to_right(&abs_path)
}

fn canonicalize_components_left_to_right(abs_path: &Path) -> PathBuf {
    let mut current = PathBuf::new();
    for component in abs_path.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if let Ok(canon) = canonicalize(&current) {
                    current = canon;
                }
                if current.file_name().is_some() {
                    current.pop();
                }
            }
            Component::Normal(part) => {
                current.push(part);
                if let Ok(canon) = canonicalize(&current) {
                    current = canon;
                }
            }
        }
    }
    shell_path(&current)
}

#[cfg(windows)]
fn normalize_posix_virtual_path(raw_norm: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw_norm.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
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

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;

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
    fn project_fingerprint_distinguishes_non_unicode_paths_and_matches_utf8() {
        assert_eq!(
            project_fingerprint(Path::new("/home/user/prój")),
            ContentDigest::sha256_of("/home/user/prój".as_bytes())
        );
        let [first, second] = names_that_are_not_unicode().map(PathBuf::from);
        assert_eq!(first.to_string_lossy(), second.to_string_lossy());
        assert_ne!(project_fingerprint(&first), project_fingerprint(&second));
    }

    #[test]
    fn relocate_context_scope_rejects_spoofed_label_and_handles_posix_and_windows_roots() {
        let victim_fp = ContentDigest::sha256_of(b"/tenants/victim");
        let decoy_fp = ContentDigest::sha256_of(b"/tmp/decoy");
        let spoofed = ExecutionContextScope::Project {
            project_fingerprint: victim_fp.clone(),
            label: Some("/tmp/decoy".to_owned()),
        };
        assert_eq!(
            relocate_context_scope(&spoofed, "/tmp/decoy", "/tmp/dst", &decoy_fp),
            None
        );

        let spoofed_nested = ExecutionContextScope::Project {
            project_fingerprint: victim_fp,
            label: Some("/tmp/decoy/sub".to_owned()),
        };
        assert_eq!(
            relocate_context_scope(&spoofed_nested, "/tmp/decoy", "/tmp/dst", &decoy_fp),
            None
        );

        let posix_child = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(b"/sub/deep"),
            label: Some("/sub/deep".to_owned()),
        };
        let moved_from_root = relocate_context_scope(
            &posix_child,
            "/",
            "/archive",
            &ContentDigest::sha256_of(b"/"),
        );
        assert_eq!(
            moved_from_root,
            Some(ExecutionContextScope::Project {
                project_fingerprint: ContentDigest::sha256_of(b"/archive/sub/deep"),
                label: Some("/archive/sub/deep".to_owned()),
            })
        );
        let moved_to_root = relocate_context_scope(
            moved_from_root.as_ref().unwrap_or(&posix_child),
            "/archive",
            "/",
            &ContentDigest::sha256_of(b"/archive"),
        );
        assert_eq!(moved_to_root, Some(posix_child));

        let win_child = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(br"C:\sub\deep"),
            label: Some(r"C:\sub\deep".to_owned()),
        };
        let win_from_root = relocate_context_scope(
            &win_child,
            r"C:\",
            r"D:\archive",
            &ContentDigest::sha256_of(br"C:\"),
        );
        assert_eq!(
            win_from_root,
            Some(ExecutionContextScope::Project {
                project_fingerprint: ContentDigest::sha256_of(br"D:\archive\sub\deep"),
                label: Some(r"D:\archive\sub\deep".to_owned()),
            })
        );
        let win_to_root = relocate_context_scope(
            win_from_root.as_ref().unwrap_or(&win_child),
            r"D:\archive",
            r"C:\",
            &ContentDigest::sha256_of(br"D:\archive"),
        );
        assert_eq!(win_to_root, Some(win_child));
    }
}
