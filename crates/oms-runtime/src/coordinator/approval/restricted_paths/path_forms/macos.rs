//! macOS links some system folders to other places and has path prefixes with a special meaning.

use std::borrow::Cow;

use super::PathForm;

pub(in super::super) const SEPARATORS: [char; 1] = ['/'];

/// First names of absolute paths that hide the real path: `/.vol/<device>/<inode>`, prefixes that
/// change how the rest is looked up, and `/Volumes`, where the name of the system volume is a link
/// to `/`.
const SPECIAL_ROOTS: [&str; 5] = [".vol", ".file", ".nofollow", ".resolve", "Volumes"];

/// Folders of `/private` that are also linked from `/`.
const PRIVATE_FOLDERS: [&str; 3] = ["etc", "tmp", "var"];

/// Where the volume with the user's files is mounted. Its folders also appear in `/`.
const DATA_VOLUME: [&str; 3] = ["System", "Volumes", "Data"];

pub(in super::super) fn workspace_root(root: &str) -> Option<String> {
    root.starts_with('/').then(|| root.to_owned())
}

pub(in super::super) fn plain_forms<'a>(raw: &'a str, root: Option<&str>) -> PathForm<'a> {
    let is_absolute = raw.starts_with('/');
    let base = if is_absolute { None } else { root };
    if !is_absolute && base.is_none() {
        return PathForm::Plain(vec![Cow::Borrowed(raw)]);
    }
    let base = names(base.unwrap_or(""), Vec::new());
    let path = names(raw, base.clone());
    let place = without_system_links(&path);
    let is_special = place.first().is_some_and(|name| {
        SPECIAL_ROOTS
            .iter()
            .any(|special| name.eq_ignore_ascii_case(special))
    });
    // A workspace can be on another volume. Its own relative paths are clear.
    let stays_on_volume =
        !is_absolute && base.get(..2).is_some_and(|start| path.starts_with(start));
    if is_special && !stays_on_volume {
        PathForm::Unclear
    } else {
        PathForm::Plain(vec![Cow::Borrowed(raw)])
    }
}

/// The names of `path` below `base`, with `..` resolved.
fn names<'a>(path: &'a str, mut base: Vec<&'a str>) -> Vec<&'a str> {
    for name in path.split('/') {
        match name {
            "" | "." => {}
            ".." => {
                base.pop();
            }
            name => base.push(name),
        }
    }
    base
}

/// The names of an absolute path from its shortest place: `/private/etc` is `/etc`, and
/// `/System/Volumes/Data/Users` is `/Users`.
pub(in super::super) fn without_system_links<'a, 'b>(segments: &'b [&'a str]) -> &'b [&'a str] {
    let segments = match segments.split_at_checked(DATA_VOLUME.len()) {
        Some((start, rest))
            if start
                .iter()
                .zip(DATA_VOLUME)
                .all(|(name, expected)| name.eq_ignore_ascii_case(expected)) =>
        {
            rest
        }
        _ => segments,
    };
    match segments {
        [private, rest @ ..]
            if private.eq_ignore_ascii_case("private")
                && rest.first().is_some_and(|name| {
                    PRIVATE_FOLDERS
                        .iter()
                        .any(|folder| name.eq_ignore_ascii_case(folder))
                }) =>
        {
            rest
        }
        _ => segments,
    }
}
