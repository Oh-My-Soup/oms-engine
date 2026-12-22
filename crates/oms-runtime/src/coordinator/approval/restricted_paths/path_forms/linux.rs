//! Linux paths have one form.

use std::borrow::Cow;

use super::PathForm;

pub(in super::super) const SEPARATORS: [char; 1] = ['/'];

pub(in super::super) fn workspace_root(root: &str) -> Option<String> {
    root.starts_with('/').then(|| root.to_owned())
}

pub(in super::super) fn plain_forms<'a>(raw: &'a str, _root: Option<&str>) -> PathForm<'a> {
    PathForm::Plain(vec![Cow::Borrowed(raw)])
}

pub(in super::super) fn without_system_links<'a, 'b>(segments: &'b [&'a str]) -> &'b [&'a str] {
    segments
}
