//! Removes the provider API key from text before it is stored or printed.

use oms_security_runtime::{
    DEFAULT_MAX_PATTERN_BYTES, MIN_REDACTED_KEY_BYTES, ProtectedSecret, StreamingLiteralRedactor,
};

use crate::CliResult;

pub(crate) fn build_cli_api_key_redactor(api_key: &str) -> CliResult<StreamingLiteralRedactor> {
    let max_pattern_bytes = api_key.len().max(DEFAULT_MAX_PATTERN_BYTES);
    let redaction_rules = if api_key.len() < MIN_REDACTED_KEY_BYTES {
        Vec::new()
    } else {
        vec![ProtectedSecret::new(
            "provider_api_key",
            api_key.as_bytes().to_vec(),
            b"[REDACTED]".to_vec(),
        )]
    };
    StreamingLiteralRedactor::new(redaction_rules, max_pattern_bytes)
        .map_err(|error| format!("failed to build streaming secret redactor: {error}"))
}

pub(crate) fn scrub_text_with_optional_redactor(
    redactor: Option<&StreamingLiteralRedactor>,
    text: &str,
) -> String {
    match redactor {
        Some(active) => String::from_utf8_lossy(&active.redact_bytes(text.as_bytes())).into_owned(),
        None => text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_api_key_is_not_a_redaction_rule() {
        let short = build_cli_api_key_redactor("localxx").unwrap();
        assert_eq!(short.redact_bytes(b"src/localxx.rs"), b"src/localxx.rs");
        let long = build_cli_api_key_redactor("localxxx").unwrap();
        assert_eq!(long.redact_bytes(b"key localxxx"), b"key [REDACTED]");
    }

    #[test]
    fn t1_h4_long_jwt_token_never_disables_cli_redactor() {
        let long_jwt = format!(
            "eyJ{}.eyJ{}.sig{}",
            "a".repeat(180),
            "b".repeat(180),
            "c".repeat(120)
        );
        assert!(long_jwt.len() > DEFAULT_MAX_PATTERN_BYTES);
        let redactor =
            build_cli_api_key_redactor(&long_jwt).expect("long JWT must still build redactor");
        let scrubbed =
            String::from_utf8(redactor.redact_bytes(format!("Bearer {long_jwt} ok").as_bytes()))
                .unwrap();
        assert_eq!(scrubbed, "Bearer [REDACTED] ok");
        assert!(!scrubbed.contains(&long_jwt));
    }
}
