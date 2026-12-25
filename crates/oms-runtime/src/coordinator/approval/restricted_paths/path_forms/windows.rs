//! Windows paths: drives, two separators, device and network paths, and the `/c/work` of Git Bash.

use std::borrow::Cow;

use super::{PathForm, has_drive};

pub(in super::super) const SEPARATORS: [char; 2] = ['/', '\\'];

/// Characters that no path contains. A path in the plain form may contain `:`, and wildcard
/// patterns (`*`, `?`) stay parseable so directory prefixes like `secrets\*` are still checked.
const FORBIDDEN: [char; 4] = ['<', '>', '"', '|'];

pub(in super::super) fn workspace_root(root: &str) -> Option<String> {
    let root = root.replace('\\', "/");
    let path = root.strip_prefix("//?/").unwrap_or(&root);
    (has_drive(path) && path.get(2..3) == Some("/")).then(|| drive_path(path))
}

pub(in super::super) fn plain_forms<'a>(raw: &'a str, root: Option<&str>) -> PathForm<'a> {
    let text = raw.replace('\\', "/");
    if let Some(rest) = text
        .strip_prefix("//?/")
        .or_else(|| text.strip_prefix("//./"))
    {
        return if is_absolute_drive_path(rest) {
            checked(vec![drive_path(rest)])
        } else {
            // A device, a volume by its number, or a network path.
            PathForm::Unclear
        };
    }
    if let Some(rest) = text.strip_prefix("//") {
        // `//server/share` can be a folder of this computer. `// text` is a comment.
        let server = rest.split('/').next().unwrap_or(rest);
        return if server.is_empty() || server.contains(char::is_whitespace) {
            PathForm::NoPath
        } else {
            PathForm::Unclear
        };
    }
    // `/C:/work` is the path of a `file://` URI.
    let text = text
        .strip_prefix('/')
        .filter(|rest| is_absolute_drive_path(rest))
        .unwrap_or(&text);
    if is_absolute_drive_path(text) {
        return checked(vec![drive_path(text)]);
    }
    let root_drive = root.and_then(|root| root.get(..3));
    if has_drive(text) {
        // `C:src` is relative to the current directory of the drive, which is the workspace at best.
        let (drive, rest) = text.split_at_checked(2).unwrap_or((text, ""));
        let is_root_drive =
            root_drive.is_some_and(|root| root.trim_start_matches('/').eq_ignore_ascii_case(drive));
        return if is_root_drive {
            checked(vec![rest.to_owned()])
        } else {
            unclear_unless_text(rest)
        };
    }
    let Some(rest) = text.strip_prefix('/') else {
        return checked(vec![text.to_owned()]);
    };
    // `/work` is on the drive of the workspace. In Git Bash `/c/work` is on the drive `C:`.
    let mut forms = Vec::with_capacity(2);
    let (first, below) = rest.split_once('/').unwrap_or((rest, ""));
    if matches!(first.as_bytes(), [letter] if letter.is_ascii_alphabetic()) {
        forms.push(format!("/{}:/{below}", first.to_ascii_lowercase()));
    }
    match root_drive {
        Some(drive) => forms.push(format!("{drive}/{rest}")),
        None if forms.is_empty() => return PathForm::Unclear,
        None => {}
    }
    checked(forms)
}

pub(in super::super) fn without_system_links<'a, 'b>(segments: &'b [&'a str]) -> &'b [&'a str] {
    segments
}

fn is_absolute_drive_path(path: &str) -> bool {
    has_drive(path) && path.as_bytes().get(2) == Some(&b'/')
}

/// The plain form of `C:/work`.
fn drive_path(path: &str) -> String {
    let (drive, rest) = path.split_at_checked(2).unwrap_or((path, ""));
    format!("/{}{rest}", drive.to_ascii_lowercase())
}

fn checked<'a>(forms: Vec<String>) -> PathForm<'a> {
    if forms.iter().any(|form| is_text(form)) {
        return PathForm::NoPath;
    }
    // Windows drops dots and spaces at the end of a name, so `.. ` may be `..`.
    let is_unclear = forms.iter().any(|form| {
        form.split('/').any(|name| {
            !matches!(name, "" | "." | "..") && name.trim_end_matches(['.', ' ']).is_empty()
        })
    });
    if is_unclear {
        PathForm::Unclear
    } else {
        PathForm::Plain(forms.into_iter().map(Cow::Owned).collect())
    }
}

fn unclear_unless_text<'a>(rest: &str) -> PathForm<'a> {
    if is_text(rest) || rest.starts_with(char::is_whitespace) {
        PathForm::NoPath
    } else {
        PathForm::Unclear
    }
}

fn is_text(path: &str) -> bool {
    path.contains(|character: char| character.is_control() || FORBIDDEN.contains(&character))
        || has_question_punctuation(path)
}

/// A `?` followed by whitespace (such as `"what? secrets/key"`) is prose punctuation rather than a
/// Windows wildcard path.
fn has_question_punctuation(path: &str) -> bool {
    path.match_indices('?').any(|(index, _)| {
        path.get(index.saturating_add(1)..)
            .and_then(|rest| rest.chars().next())
            .is_some_and(char::is_whitespace)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_wildcard_paths_are_not_dropped_as_no_path() {
        assert_eq!(SEPARATORS, ['/', '\\']);
        let root = workspace_root(r"C:\Users\me\ws").expect("valid windows root");
        assert_eq!(root, "/c:/Users/me/ws");
        assert_eq!(without_system_links(&["c:", "Users"]), &["c:", "Users"]);

        for raw in [
            "secrets/*",
            r"secrets\*.pem",
            r"secrets\?.key",
            "s*/key.txt",
            r"s?\key.txt",
            r"?ecrets\key.txt",
            r"C:\Users\me\ws\secrets\*.txt",
            r"C:\Users\me\ws\s*\key.txt",
            r"D:\keys\*",
            "/c/Users/me/ws/secrets/*",
        ] {
            assert!(
                matches!(plain_forms(raw, Some(&root)), PathForm::Plain(_)),
                "wildcard path `{raw}` must remain Plain on Windows so directory prefixes are checked"
            );
        }

        assert!(matches!(
            plain_forms(r"D:*.pem", Some(&root)),
            PathForm::Unclear
        ));

        for text in [
            "// see secrets/key",
            "a\nb/c",
            "what? secrets/key",
            "x: y/z",
            "<a href=\"/b\">",
        ] {
            assert!(
                matches!(plain_forms(text, Some(&root)), PathForm::NoPath),
                "non-path text `{text}` should stay NoPath"
            );
        }
    }
}
