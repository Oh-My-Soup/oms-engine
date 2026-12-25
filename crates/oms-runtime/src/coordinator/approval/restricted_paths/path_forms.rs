//! The different texts that name one path on one system, brought into a single form.
//!
//! The plain form has `/` between the names and starts with `/` if it is absolute. A Windows drive
//! is its first name: `C:\work` becomes `/c:/work`.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(windows, test))]
pub(super) mod windows;

use std::borrow::Cow;

#[cfg(target_os = "linux")]
pub(super) use linux::{SEPARATORS, plain_forms, without_system_links, workspace_root};
#[cfg(target_os = "macos")]
pub(super) use macos::{SEPARATORS, plain_forms, without_system_links, workspace_root};
#[cfg(windows)]
pub(super) use windows::{SEPARATORS, plain_forms, without_system_links, workspace_root};

/// What a text says as a path.
pub(super) enum PathForm<'a> {
    /// The plain form, or two if the text means different files to different programs.
    Plain(Vec<Cow<'a, str>>),
    /// A path that does not say in which folder the file is.
    #[cfg_attr(
        all(target_os = "linux", not(test)),
        expect(dead_code, reason = "Linux has no such paths")
    )]
    Unclear,
    /// No file can have this path.
    #[cfg_attr(
        all(unix, not(test)),
        expect(dead_code, reason = "Unix allows every character in a name")
    )]
    NoPath,
}

/// Whether a path starts with a drive letter and a colon.
pub(super) fn has_drive(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
}
