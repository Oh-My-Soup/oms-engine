//! Downloads from remote stores without redirects and with limits for size and time.

use std::{error::Error, fmt::Write, time::Duration};

/// Deadline for a module archive. The deadline for metadata is too short for up to 256 MiB, and a
/// server that stops sending is noticed much earlier.
pub(crate) const ARCHIVE_DOWNLOAD_TIMEOUT: Duration = Duration::from_mins(15);

/// Build a client that follows no redirect and gives up when the server sends nothing for
/// `idle_timeout`. Every request needs a deadline of its own.
pub(crate) fn client(idle_timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(idle_timeout)
        .read_timeout(idle_timeout)
        .build()
        .map_err(|error| format!("failed to build HTTP client: {}", with_causes(&error)))
}

/// Read a response body of at most `max_bytes`.
pub(crate) async fn read_bounded(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(length) = response.content_length() {
        if length > max_bytes as u64 {
            return Err(format!(
                "Content-Length {length} exceeds maximum allowed {max_bytes} bytes"
            ));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        format!(
            "error reading HTTP response stream: {}",
            with_causes(&error)
        )
    })? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "response body exceeds maximum allowed {max_bytes} bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The text of `error` with its causes. An error of `reqwest` does not say itself whether, for
/// example, the connection was refused or the certificate is invalid.
pub(crate) fn with_causes(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(source) = cause {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "writing into a String cannot fail"
        )]
        let _ = write!(text, ": {source}");
        cause = source.source();
    }
    text
}
