//! Finds out whether a call touches a folder that the user restricted. Works on text alone.
//!
//! Tools report their paths in their capabilities. A module in a sandbox cannot do that for a
//! single call, so the string arguments of every call are checked too, and a call of a module that
//! can use files but names no path counts as restricted.

use std::{borrow::Cow, path::Path};

use oms_contracts::{RelativeResourcePath, ResourceHandleId};
use serde_json::Value;

/// Arguments that always hold a path or a list of paths. A value here that cannot be judged counts
/// as restricted. Other arguments can hold any text, so they count only if they lie in a folder.
const PATH_ARGUMENTS: [&str; 12] = [
    "path",
    "rel_path",
    "file",
    "file_path",
    "paths",
    "files",
    "directory",
    "cwd",
    "working_dir",
    "working_subdir",
    "old_path",
    "new_path",
];

const FILE_SCHEME: &str = "file://";

/// The restricted folders of a session.
pub(super) struct RestrictedPaths<'a> {
    pub(super) folders: &'a [String],
    pub(super) workspace_root: Option<&'a Path>,
}

impl RestrictedPaths<'_> {
    /// Whether a call with these resource handles, capability subpaths and arguments touches one
    /// of the folders. `must_name_path` is set for a call that can use files but cannot report
    /// which ones.
    pub(super) fn restrict(
        &self,
        handles: &[ResourceHandleId],
        subpaths: &[RelativeResourcePath],
        arguments: &Value,
        must_name_path: bool,
    ) -> bool {
        if self.folders.is_empty() {
            return false;
        }
        if handles
            .iter()
            .any(|handle| self.folders.iter().any(|path| path == handle.as_str()))
        {
            return true;
        }

        let root = self
            .workspace_root
            .and_then(Path::to_str)
            .filter(|root| root.starts_with('/'));
        let folders: Option<Vec<LexicalPath>> = self
            .folders
            .iter()
            .map(|path| LexicalPath::parse(path, root))
            .collect();
        let named = || {
            subpaths
                .iter()
                .map(RelativeResourcePath::as_str)
                .chain(named_paths(arguments))
        };
        if must_name_path && named().next().is_none() {
            return true;
        }
        let Some(folders) = folders else {
            return named().next().is_some()
                || any_string(arguments, &mut |text| text.contains('/'));
        };

        named().any(|path| {
            LexicalPath::parse(path, root)
                .is_none_or(|target| folders.iter().any(|folder| folder.may_contain(&target)))
        }) || any_string(arguments, &mut |text| {
            is_path_in_folder(text, &folders, root)
        })
    }
}

/// The values of [`PATH_ARGUMENTS`].
fn named_paths(arguments: &Value) -> impl Iterator<Item = &str> {
    PATH_ARGUMENTS
        .iter()
        .filter_map(|name| arguments.get(name))
        .flat_map(|value| {
            let items = match value {
                Value::Array(items) => items.as_slice(),
                single => std::slice::from_ref(single),
            };
            items.iter().filter_map(Value::as_str)
        })
}

/// Whether `matches` accepts any string in `value`, at any depth.
fn any_string(value: &Value, matches: &mut impl FnMut(&str) -> bool) -> bool {
    match value {
        Value::String(text) => matches(text),
        Value::Array(items) => items.iter().any(|item| any_string(item, matches)),
        Value::Object(fields) => fields.values().any(|field| any_string(field, matches)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Whether `text`, which can be anything, is a path or a `file://` URI in one of the `folders`.
fn is_path_in_folder(text: &str, folders: &[LexicalPath], root: Option<&str>) -> bool {
    let text = text.trim();
    let is_uri = text
        .get(..FILE_SCHEME.len())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(FILE_SCHEME));
    let path = if is_uri {
        match file_uri_path(text) {
            Some(path) => Cow::Owned(path),
            None => return true,
        }
    } else {
        Cow::Borrowed(text)
    };
    let Some(target) = LexicalPath::parse_with_parents(&path, root) else {
        return false;
    };
    folders.iter().any(|folder| {
        // In a restricted workspace every word would be a path.
        let is_path = path.contains('/') || !folder.contains_root(root);
        is_path && folder.contains(&target)
    })
}

/// The decoded path of a `file://` URI of this machine.
fn file_uri_path(uri: &str) -> Option<String> {
    let rest = uri.get(FILE_SCHEME.len()..)?;
    let encoded = rest.strip_prefix("localhost").unwrap_or(rest);
    if !encoded.starts_with('/') {
        return None;
    }
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut bytes = encoded.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            u8::try_from(high * 16 + low).ok()?
        } else {
            byte
        });
    }
    String::from_utf8(decoded).ok()
}

/// A path without empty and `.` segments. Absolute if the workspace root is known.
struct LexicalPath {
    absolute: bool,
    clean: String,
}

impl LexicalPath {
    /// `None` for a path with `..`, NUL, a backslash or a drive letter.
    fn parse(raw: &str, root: Option<&str>) -> Option<Self> {
        let is_drive = matches!(raw.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic());
        if is_drive || raw.contains(['\0', '\\']) || raw.split('/').any(|part| part == "..") {
            return None;
        }
        Self::parse_with_parents(raw, root)
    }

    /// Like [`Self::parse`], but resolves `..`. `None` if the text cannot be a path or if the path
    /// leaves a root that is not known.
    fn parse_with_parents(raw: &str, root: Option<&str>) -> Option<Self> {
        let is_absolute = raw.starts_with('/');
        let base = root.filter(|_| !is_absolute);
        let absolute = is_absolute || base.is_some();
        let mut segments: Vec<&str> = Vec::new();
        for segment in base.unwrap_or("").split('/').chain(raw.split('/')) {
            match segment {
                "" | "." => {}
                ".." => {
                    if segments.pop().is_none() && !absolute {
                        return None;
                    }
                }
                name => segments.push(name),
            }
        }
        let clean = segments.join("/");
        // No file has a longer path, and no path contains NUL.
        (clean.len() <= RelativeResourcePath::MAX_LEN && !clean.contains('\0'))
            .then_some(Self { absolute, clean })
    }

    fn contains(&self, target: &Self) -> bool {
        self.absolute == target.absolute
            && (self.clean.is_empty()
                || target
                    .clean
                    .strip_prefix(&self.clean)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')))
    }

    /// Like [`Self::contains`], but `true` for an absolute target and a folder of a workspace whose
    /// place is not known.
    fn may_contain(&self, target: &Self) -> bool {
        self.contains(target) || (target.absolute && !self.absolute)
    }

    fn contains_root(&self, root: Option<&str>) -> bool {
        Self::parse_with_parents("", root).is_some_and(|root| self.contains(&root))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn is_restricted_in(root: Option<&str>, folders: &[&str], arguments: &Value) -> bool {
        let folders: Vec<String> = folders.iter().map(|path| (*path).to_owned()).collect();
        RestrictedPaths {
            folders: &folders,
            workspace_root: root.map(Path::new),
        }
        .restrict(&[], &[], arguments, false)
    }

    fn is_restricted(folders: &[&str], arguments: &Value) -> bool {
        is_restricted_in(None, folders, arguments)
    }

    #[test]
    fn every_path_argument_is_checked() {
        for arguments in [
            json!({ "path": "./secrets//key" }),
            json!({ "rel_path": "secrets" }),
            json!({ "file": "secrets/key" }),
            json!({ "command": "ls", "working_subdir": "secrets" }),
            json!({ "paths": ["public/a", "secrets/b"] }),
            json!({ "path": "public/../secrets" }),
            json!({ "path": "C:/secrets" }),
            json!({ "path": "/home/user/project/secrets/key" }),
        ] {
            assert!(is_restricted(&["secrets"], &arguments), "{arguments}");
        }
        for arguments in [
            json!({ "path": "public/readme.md" }),
            json!({ "path": "secrets2/key" }),
            json!({ "command": "ls" }),
        ] {
            assert!(!is_restricted(&["secrets"], &arguments), "{arguments}");
        }
    }

    #[test]
    fn a_path_is_found_under_any_argument_name() {
        for arguments in [
            json!({ "action": "open", "file": "a.out", "output_db": "secrets/x.sqlite" }),
            json!({ "output_db": "out/../secrets/x.sqlite" }),
            json!({ "output_db": "../ws/secrets/x.sqlite" }),
            json!({ "program": "/ws/secrets/app" }),
            json!({ "uri": "file:///ws/secrets/key.rs" }),
            json!({ "uri": "FILE://localhost/ws/%73ecrets/key.rs" }),
            json!({ "uri": "file://ws/%zz" }),
            json!({ "options": { "sources": ["a", "secrets"] } }),
        ] {
            assert!(
                is_restricted_in(Some("/ws"), &["secrets"], &arguments),
                "{arguments}"
            );
        }
        for arguments in [
            json!({ "output_db": "out/x.sqlite" }),
            json!({ "uri": "file:///ws/src/secrets.rs" }),
            json!({ "text": "the secrets/ folder" }),
            json!({ "text": "../../.." }),
        ] {
            assert!(
                !is_restricted_in(Some("/ws"), &["secrets"], &arguments),
                "{arguments}"
            );
        }
    }

    #[test]
    fn a_relative_folder_restricts_only_its_own_absolute_paths_if_the_root_is_known() {
        for (path, restricted) in [
            ("/ws/bin/app", false),
            ("/ws/secrets/app", true),
            ("/other/secrets/app", false),
        ] {
            let arguments = json!({ "file": path });
            assert_eq!(
                is_restricted_in(Some("/ws"), &["secrets"], &arguments),
                restricted,
                "{path}"
            );
        }
        assert!(is_restricted_in(
            Some("/ws"),
            &["/ws/secrets"],
            &json!({ "path": "secrets/key" })
        ));
    }

    #[test]
    fn a_word_is_not_a_path_in_a_restricted_workspace() {
        let list = json!({ "action": "list" });
        for folder in [".", "/ws", "/"] {
            assert!(!is_restricted_in(Some("/ws"), &[folder], &list), "{folder}");
            for arguments in [json!({ "output_db": "out/x" }), json!({ "path": "x" })] {
                assert!(
                    is_restricted_in(Some("/ws"), &[folder], &arguments),
                    "{folder} {arguments}"
                );
            }
        }
    }

    #[test]
    fn a_path_of_a_capability_is_checked() {
        let subpath = RelativeResourcePath::parse("secrets/key").unwrap();
        let folders = ["secrets".to_owned()];
        let restricted = RestrictedPaths {
            folders: &folders,
            workspace_root: None,
        };
        assert!(restricted.restrict(&[], &[subpath], &json!({}), false));
    }

    #[test]
    fn a_module_with_files_must_name_a_path() {
        let folders = ["secrets".to_owned()];
        let restricted = |folders, arguments: Value| {
            RestrictedPaths {
                folders,
                workspace_root: None,
            }
            .restrict(&[], &[], &arguments, true)
        };
        assert!(restricted(&folders, json!({ "query": "x" })));
        assert!(!restricted(&folders, json!({ "path": "src/a" })));
        assert!(!restricted(&[], json!({ "query": "x" })));
    }

    #[test]
    fn an_absolute_folder_restricts_absolute_paths_below_it() {
        let restricted = ["/etc/ssh"];
        assert!(is_restricted(
            &restricted,
            &json!({ "path": "/etc/ssh/key" })
        ));
        assert!(!is_restricted(
            &restricted,
            &json!({ "path": "/etc/hosts" })
        ));
        assert!(!is_restricted(&restricted, &json!({ "path": "etc/ssh" })));
    }

    #[test]
    fn a_folder_that_cannot_be_parsed_restricts_every_path() {
        for arguments in [json!({ "path": "a" }), json!({ "output_db": "out/a" })] {
            assert!(is_restricted(&["../other"], &arguments), "{arguments}");
        }
    }
}
