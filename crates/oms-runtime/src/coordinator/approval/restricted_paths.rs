//! Finds out whether a call touches a folder that the user restricted. Works on text alone.
//!
//! Tools report their paths in their capabilities. Modules in a sandbox cannot do that for a
//! single call, and built-in workspace-scanning tools (such as `grep`, `glob`, `workspace_tree`,
//! `list_dir`, `ast_grep`, `ast_edit`, or `git`) can traverse unreported files below a directory
//! or root, so the string arguments of every call are checked too. Any call that can reach
//! unreported files counts as restricted if it names no path, or names a folder with a restricted
//! one below it.
//!
//! Names are compared without case and in every spelling that the system accepts for one file. On
//! Linux two folders whose names differ only in case are then both restricted. A path in a form
//! that hides which file it means, such as a Windows device path, counts as restricted.

mod path_forms;

use std::{borrow::Cow, path::Path};

use oms_contracts::{RelativeResourcePath, ResourceHandleId};
use oms_platform_fs_safe::names::may_be_same_name;
use serde_json::Value;

use self::path_forms::{PathForm, SEPARATORS, plain_forms};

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
    /// which ones: such a call can also read everything below a folder that it names.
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
            .and_then(path_forms::workspace_root);
        let root = root.as_deref();
        let mut folders = Vec::with_capacity(self.folders.len());
        let mut are_folders_known = true;
        for path in self.folders {
            match LexicalPath::parse(path, root) {
                Some(forms) => folders.extend(forms),
                None => are_folders_known = false,
            }
        }
        let named = || {
            subpaths
                .iter()
                .map(RelativeResourcePath::as_str)
                .chain(named_paths(arguments))
        };
        if must_name_path && named().next().is_none() {
            return true;
        }
        if !are_folders_known {
            return named().next().is_some()
                || any_string(arguments, &mut |text| text.contains(SEPARATORS));
        }

        let touches = |target: &LexicalPath| {
            folders.iter().any(|folder| {
                folder.may_contain(target, true)
                    || (must_name_path && target.may_contain(folder, true))
            })
        };
        named().any(|path| {
            LexicalPath::parse(path, root).is_none_or(|targets| targets.iter().any(touches))
        }) || any_string(arguments, &mut |text| {
            is_path_in_folder(text, &folders, root, must_name_path)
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

/// Whether `text`, which can be anything, is a path or a `file://` URI in one of the `folders`, or
/// with `or_around` of a folder that contains one of them.
fn is_path_in_folder(
    text: &str,
    folders: &[LexicalPath],
    root: Option<&str>,
    or_around: bool,
) -> bool {
    let text = text.trim();
    if text.is_empty() {
        return false;
    }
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
    let targets = match LexicalPath::parse_with_parents(&path, root) {
        Parsed::Paths(targets) => targets,
        Parsed::Unclear => return true,
        Parsed::NoPath => return false,
    };
    let match_wildcards = path.contains(SEPARATORS) && !path.chars().any(char::is_whitespace);
    folders.iter().any(|folder| {
        // In a restricted workspace every word would be a path.
        let is_path = path.contains(SEPARATORS) || !folder.contains_root(root);
        targets.iter().any(|target| {
            (is_path && folder.contains(target, match_wildcards))
                || (or_around && target.contains(folder, match_wildcards))
        })
    })
}

/// The decoded path of a `file://` URI of this machine, stripping any `?query` or `#fragment`.
fn file_uri_path(uri: &str) -> Option<String> {
    let rest = uri.get(FILE_SCHEME.len()..)?;
    let encoded = rest.strip_prefix("localhost").unwrap_or(rest);
    if !encoded.starts_with('/') {
        return None;
    }
    let encoded = encoded.split(['?', '#']).next().unwrap_or(encoded);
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

/// What a text means as a path.
enum Parsed {
    /// The path, or several if the text can mean different files.
    Paths(Vec<LexicalPath>),
    /// A path of which the text does not say where it leads.
    Unclear,
    /// No file can have this path.
    NoPath,
}

/// A path without empty and `.` segments. Absolute if the workspace root is known.
struct LexicalPath {
    absolute: bool,
    clean: String,
}

impl LexicalPath {
    /// `None` for a path with `..` or NUL, and for one that does not say where it leads. On Unix
    /// that includes a backslash and a drive letter.
    fn parse(raw: &str, root: Option<&str>) -> Option<Vec<Self>> {
        if raw.contains('\0') || raw.split(SEPARATORS).any(|part| part == "..") {
            return None;
        }
        if cfg!(unix) && (raw.contains('\\') || path_forms::has_drive(raw)) {
            return None;
        }
        match Self::parse_with_parents(raw, root) {
            Parsed::Paths(paths) => Some(paths),
            Parsed::Unclear | Parsed::NoPath => None,
        }
    }

    /// Like [`Self::parse`], but resolves `..`.
    fn parse_with_parents(raw: &str, root: Option<&str>) -> Parsed {
        let forms = match plain_forms(raw, root) {
            PathForm::Plain(forms) => forms,
            PathForm::Unclear => return Parsed::Unclear,
            PathForm::NoPath => return Parsed::NoPath,
        };
        let paths: Vec<Self> = forms
            .iter()
            .filter_map(|form| Self::resolve(form, root))
            .collect();
        if paths.is_empty() {
            Parsed::NoPath
        } else {
            Parsed::Paths(paths)
        }
    }

    /// `None` if the text cannot be a path or if the path leaves a root that is not known.
    fn resolve(raw: &str, root: Option<&str>) -> Option<Self> {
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
        let clean = if absolute {
            path_forms::without_system_links(&segments).join("/")
        } else {
            segments.join("/")
        };
        // No file has a longer path, and no path contains NUL.
        (clean.len() <= RelativeResourcePath::MAX_LEN && !clean.contains('\0'))
            .then_some(Self { absolute, clean })
    }

    fn contains(&self, target: &Self, match_wildcards: bool) -> bool {
        if self.absolute != target.absolute {
            return false;
        }
        if self.clean.is_empty() {
            return true;
        }
        let mut names = target.clean.split('/');
        for folder in self.clean.split('/') {
            let Some(name) = names.next() else {
                return false;
            };
            if match_wildcards && is_globstar(name) {
                return true;
            }
            if !segment_may_match(folder, name, match_wildcards) {
                return false;
            }
        }
        true
    }

    /// Like [`Self::contains`], but `true` for an absolute target and a folder of a workspace whose
    /// place is not known.
    fn may_contain(&self, target: &Self, match_wildcards: bool) -> bool {
        self.contains(target, match_wildcards) || (target.absolute && !self.absolute)
    }

    fn contains_root(&self, root: Option<&str>) -> bool {
        Self::resolve("", root).is_some_and(|root| self.contains(&root, false))
    }
}

/// Whether a path segment is a recursive globstar (`**`) that can span multiple folders.
fn is_globstar(segment: &str) -> bool {
    segment.contains("**")
}

/// Whether two non-empty path segments may refer to the same folder name.
///
/// When `match_wildcards` is set, any segment containing `*`, `?`, `[`, or `{` counts as
/// potentially matching every non-empty folder name.
fn segment_may_match(folder: &str, name: &str, match_wildcards: bool) -> bool {
    may_be_same_name(folder, name)
        || (match_wildcards
            && !folder.is_empty()
            && !name.is_empty()
            && (has_wildcard(name) || has_wildcard(folder)))
}

fn has_wildcard(segment: &str) -> bool {
    segment.contains(['*', '?', '[', '{'])
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A Unix root is on the drive `C:` on Windows.
    fn is_restricted_in(root: Option<&str>, folders: &[&str], arguments: &Value) -> bool {
        let root = root.map(|root| {
            if cfg!(windows) && root.starts_with('/') {
                format!("C:{root}")
            } else {
                root.to_owned()
            }
        });
        let folders: Vec<String> = folders.iter().map(|path| (*path).to_owned()).collect();
        RestrictedPaths {
            folders: &folders,
            workspace_root: root.as_deref().map(Path::new),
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
        assert!(!restricted(
            &folders,
            json!({ "path": "src/a", "query": "" })
        ));
        assert!(!restricted(&[], json!({ "query": "x" })));
    }

    #[test]
    fn a_module_with_files_must_not_name_a_folder_around_a_restricted_one() {
        let folders = ["src/secrets".to_owned()];
        let root = if cfg!(windows) { "C:/ws" } else { "/ws" };
        for workspace_root in [None, Some(Path::new(root))] {
            let restricted = RestrictedPaths {
                folders: &folders,
                workspace_root,
            };
            for path in [".", "", "src", "./src/", "lib/..", "SRC"] {
                let arguments = json!({ "query": "x", "path": path });
                assert!(
                    path == "lib/.." || !restricted.restrict(&[], &[], &arguments, false),
                    "{path}"
                );
                assert!(restricted.restrict(&[], &[], &arguments, true), "{path}");
            }
            for arguments in [
                json!({ "path": root }),
                json!({ "path": "lib", "options": { "extra_dir": "src" } }),
                json!({ "path": "lib", "extra_dir": "." }),
            ] {
                assert!(
                    restricted.restrict(&[], &[], &arguments, true),
                    "{arguments}"
                );
            }
            for path in ["lib", "src/a.rs", "src/secret"] {
                let arguments = json!({ "query": "x", "path": path });
                assert!(!restricted.restrict(&[], &[], &arguments, true), "{path}");
            }

            let around = RelativeResourcePath::parse("src").unwrap();
            let arguments = json!({ "path": "src/a.rs" });
            assert!(restricted.restrict(&[], &[around], &arguments, true));
        }
    }

    #[test]
    fn an_absolute_folder_restricts_absolute_paths_below_it() {
        let drive = if cfg!(windows) { "C:" } else { "" };
        let restricted = [&*format!("{drive}/etc/ssh")];
        assert!(is_restricted(
            &restricted,
            &json!({ "path": format!("{drive}/etc/ssh/key") })
        ));
        assert!(!is_restricted(
            &restricted,
            &json!({ "path": format!("{drive}/etc/hosts") })
        ));
        assert!(!is_restricted(&restricted, &json!({ "path": "etc/ssh" })));
    }

    #[test]
    fn a_folder_that_cannot_be_parsed_restricts_every_path() {
        for arguments in [json!({ "path": "a" }), json!({ "output_db": "out/a" })] {
            assert!(is_restricted(&["../other"], &arguments), "{arguments}");
        }
    }

    #[test]
    fn a_restricted_folder_is_found_in_every_spelling() {
        for (folder, path) in [
            ("secrets", "SECRETS/key"),
            ("Secrets", "secrets"),
            ("caf\u{e9}", "cafe\u{301}/key"),
            ("stra\u{df}e", "STRASSE/key"),
        ] {
            for arguments in [json!({ "path": path }), json!({ "output_db": path })] {
                assert!(
                    is_restricted_in(Some("/ws"), &[folder], &arguments),
                    "{folder} {arguments}"
                );
            }
        }
        assert!(is_restricted_in(
            Some("/WS"),
            &["secrets"],
            &json!({ "path": "/ws/Secrets/key" })
        ));
        assert!(!is_restricted(&["secrets"], &json!({ "path": "secret" })));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn system_links_of_macos_do_not_hide_a_folder() {
        for (folder, path) in [
            ("/etc/ssh", "/private/etc/ssh/key"),
            ("/private/var/x", "/var/x/key"),
            ("/Users/me/x", "/System/Volumes/Data/Users/me/x/key"),
            ("/Users/me/x", "/.vol/1/2"),
            ("/Users/me/x", "/.nofollow/Users/me/x"),
            ("/Users/me/x", "/Volumes/Macintosh HD/Users/me/x/key"),
            ("/Users/me/x", "/tmp/../volumes/Macintosh HD/Users/me/x"),
            (
                "/Users/me/x",
                "/System/Volumes/Data/Volumes/Macintosh HD/Users",
            ),
        ] {
            assert!(
                is_restricted(&[folder], &json!({ "output_db": path })),
                "{path}"
            );
        }

        // The paths of a workspace on another volume are still compared.
        for (path, restricted) in [
            ("src/a.rs", false),
            ("secrets/key", true),
            ("../../Macintosh HD/Users", true),
        ] {
            assert_eq!(
                is_restricted_in(
                    Some("/Volumes/Work/ws"),
                    &["secrets"],
                    &json!({ "output_db": path })
                ),
                restricted,
                "{path}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_restricted_folder_is_found_in_every_windows_form() {
        let is_restricted = |arguments: &Value| {
            is_restricted_in(Some(r"C:\Users\me\ws"), &["secrets", r"D:\keys"], arguments)
        };
        for path in [
            r"secrets\key",
            r".\src\..\secrets\key",
            "secrets./key",
            "secrets /key",
            r"secrets::$INDEX_ALLOCATION\key",
            r"SECRET~1\key",
            r"c:\users\ME\ws\secrets\key",
            "C:/Users/me/ws/secrets",
            r"\\?\C:\Users\me\ws\secrets\key",
            r"\Users\me\ws\secrets\key",
            "/c/Users/me/ws/secrets/key",
            "C:secrets/key",
            r"\\localhost\c$\Users\me\ws\secrets",
            r"\\?\Volume{0}\Users",
            r"\\.\PhysicalDrive0",
            "file:///C:/Users/me/ws/secrets/key",
            "file:///c%3A/Users/me/ws/secrets/key",
            r"d:\Keys\a",
            "/d/keys/a",
        ] {
            for arguments in [json!({ "path": path }), json!({ "output_db": path })] {
                assert!(is_restricted(&arguments), "{arguments}");
            }
        }
        for path in [
            r"src\key",
            r"C:\Users\me\ws\src",
            r"D:\other",
            "/d/other",
            "/c/Users/me/ws/src",
        ] {
            for arguments in [json!({ "path": path }), json!({ "output_db": path })] {
                assert!(!is_restricted(&arguments), "{arguments}");
            }
        }
        for text in [
            "// see secrets/key",
            "a\nb/c",
            "what? secrets/key",
            "x: y/z",
            "<a href=\"/b\">",
        ] {
            assert!(!is_restricted(&json!({ "text": text })), "{text}");
        }
        for arguments in [
            json!({ "path": "s*/key.txt" }),
            json!({ "path": r"s?\key.txt" }),
            json!({ "path": r"?ecrets\key.txt" }),
            json!({ "path": r"C:\Users\me\ws\s*\key.txt" }),
            json!({ "glob": "secrets/*" }),
            json!({ "pattern": r"secrets\*.pem" }),
            json!({ "uri": "file:///C:/Users/me/ws/secrets/key.txt?raw=1" }),
            json!({ "uri": "file:///C:/Users/me/ws/secrets#section" }),
        ] {
            assert!(is_restricted(&arguments), "{arguments}");
        }
    }

    #[test]
    fn wildcard_segments_match_restricted_folders_without_matching_unrelated_paths() {
        for workspace_root in [None, Some("/ws")] {
            for path in [
                "s*/key.txt",
                "s?/key.txt",
                "?ecrets/key.txt",
                "*/key.txt",
                "**/key.txt",
                "{secrets,src}/key.txt",
                "[s]ecrets/key.txt",
                "secrets/*",
                "secrets/?.pem",
            ] {
                for arguments in [json!({ "path": path }), json!({ "glob": path })] {
                    assert!(
                        is_restricted_in(workspace_root, &["secrets"], &arguments),
                        "root={workspace_root:?} args={arguments}"
                    );
                }
            }

            for path in [
                "src/key.txt",
                "src/*.rs",
                "public/readme.md",
                "secrets2/key",
            ] {
                for arguments in [json!({ "path": path }), json!({ "glob": path })] {
                    assert!(
                        !is_restricted_in(workspace_root, &["secrets"], &arguments),
                        "root={workspace_root:?} args={arguments}"
                    );
                }
            }
        }

        // Recursive globstar and parent-wildcard matching for nested restricted folders.
        assert!(is_restricted_in(
            Some("/ws"),
            &["src/secrets"],
            &json!({ "path": "**/key.txt" }),
        ));
        assert!(is_restricted_in(
            Some("/ws"),
            &["src/secrets"],
            &json!({ "path": "src/s*/key.txt" }),
        ));
        assert!(is_restricted_in(
            Some("/ws"),
            &["src/secrets"],
            &json!({ "path": "s*/?ecrets/key.txt" }),
        ));
        assert!(!is_restricted_in(
            Some("/ws"),
            &["src/secrets"],
            &json!({ "path": "lib/**/key.txt" }),
        ));

        let nested_folders = ["src/secrets".to_owned()];
        let restricted = RestrictedPaths {
            folders: &nested_folders,
            workspace_root: None,
        };
        assert!(restricted.restrict(&[], &[], &json!({ "path": "s*" }), true));
        assert!(restricted.restrict(&[], &[], &json!({ "path": "s?" }), true));
        assert!(!restricted.restrict(&[], &[], &json!({ "path": "lib" }), true));

        // Non-path arguments containing wildcards/punctuation without a path separator or with
        // whitespace must not trigger false positives when a folder below workspace is restricted.
        for workspace_root in [None, Some("/ws")] {
            for safe_args in [
                json!({ "path": "src/main.rs", "pattern": "fn .*" }),
                json!({ "path": "src/main.rs", "content": "let x = parse(input)?;" }),
                json!({ "query": "how does this work?" }),
            ] {
                assert!(
                    !is_restricted_in(workspace_root, &["secrets"], &safe_args),
                    "non-path text must not match restricted folder: root={workspace_root:?} args={safe_args}"
                );
            }
        }
    }

    #[test]
    fn windows_path_rules_treat_wildcard_segments_as_restricted_across_platforms() {
        use path_forms::windows::plain_forms as windows_plain_forms;

        let root = path_forms::windows::workspace_root(r"C:\Users\me\ws")
            .expect("valid windows workspace root");
        let resolve_windows = |raw: &str| -> Option<Vec<LexicalPath>> {
            match windows_plain_forms(raw, Some(&root)) {
                PathForm::Plain(forms) => Some(
                    forms
                        .iter()
                        .filter_map(|form| LexicalPath::resolve(form, Some(&root)))
                        .collect(),
                ),
                PathForm::Unclear | PathForm::NoPath => None,
            }
        };
        let folders: Vec<LexicalPath> = ["secrets", r"D:\keys"]
            .into_iter()
            .flat_map(|folder| resolve_windows(folder).expect("valid restricted folder"))
            .collect();

        for raw in [
            "s*/key.txt",
            r"s*\key.txt",
            "s?/key.txt",
            r"?ecrets\key.txt",
            r"secrets\*",
            r"C:\Users\me\ws\s*\key.txt",
            r"D:\k?\a.pem",
            "/c/Users/me/ws/s*/key.txt",
        ] {
            let targets = resolve_windows(raw).expect("wildcard path parses as Plain on Windows");
            assert!(
                targets
                    .iter()
                    .any(|target| folders.iter().any(|folder| folder.contains(target, true))),
                "Windows wildcard path `{raw}` must match restricted folder"
            );
        }

        for raw in [
            r"src\key.txt",
            r"src\*.rs",
            r"C:\Users\me\ws\src\key.txt",
            r"D:\other\key.txt",
        ] {
            let targets = resolve_windows(raw).expect("safe path parses as Plain on Windows");
            assert!(
                !targets
                    .iter()
                    .any(|target| folders.iter().any(|folder| folder.contains(target, true))),
                "Windows non-matching path `{raw}` must not match restricted folder"
            );
        }

        assert!(matches!(
            windows_plain_forms("what? secrets/key", Some(&root)),
            PathForm::NoPath
        ));
    }

    #[test]
    fn file_uri_with_query_or_fragment_cannot_bypass_restricted_paths() {
        for arguments in [
            json!({ "uri": "file:///ws/secrets?x" }),
            json!({ "uri": "file:///ws/secrets#x" }),
            json!({ "uri": "file:///ws/secrets/?raw=1" }),
            json!({ "uri": "file:///ws/secrets/key.txt?raw=1#top" }),
            json!({ "glob": "secrets/*" }),
            json!({ "pattern": "secrets/?.pem" }),
        ] {
            assert!(
                is_restricted_in(Some("/ws"), &["secrets"], &arguments),
                "{arguments}"
            );
        }
        assert!(!is_restricted_in(
            Some("/ws"),
            &["secrets"],
            &json!({ "uri": "file:///ws/public/readme.md?raw=1#intro" }),
        ));
    }
}
