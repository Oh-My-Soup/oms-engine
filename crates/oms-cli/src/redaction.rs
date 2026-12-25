//! Removes the provider API key from text before it is stored or printed.

use oms_security_runtime::StreamingLiteralRedactor;

pub(crate) fn scrub_text_with_optional_redactor(
    redactor: Option<&StreamingLiteralRedactor>,
    text: &str,
) -> String {
    match redactor {
        Some(active) => String::from_utf8_lossy(&active.redact_bytes(text.as_bytes())).into_owned(),
        None => text.to_owned(),
    }
}
