//! Replaces plugin root placeholders with checked relative paths.

use std::collections::BTreeSet;

use crate::{error::StoreError, tuf::validate_relative_path_with_kernel};

pub(super) const CLAUDE_ROOT_PLACEHOLDER: &str = "${CLAUDE_PLUGIN_ROOT}";

pub(super) const OMS_ROOT_PLACEHOLDER: &str = "${OMS_PLUGIN_ROOT}";

/// Scan free-form text (Markdown `SKILL.md`, `commands/*.md`, `rules/*.md`, `prompts/*.md`, or
/// env values) for `${CLAUDE_PLUGIN_ROOT}` and `${OMS_PLUGIN_ROOT}`, validating every attached
/// relative path via `oms-store-kernel`'s [`validate_relative_path_with_kernel`] and rejecting
/// `..` traversal, absolute escapes, backslashes, or shell metacharacter injection.
pub fn substitute_plugin_root_in_text(
    input: &str,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<String, StoreError> {
    if input.bytes().any(|byte| byte == 0) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: "NUL byte rejected in plugin asset text".to_owned(),
        });
    }
    if !input.contains(CLAUDE_ROOT_PLACEHOLDER) && !input.contains(OMS_ROOT_PLACEHOLDER) {
        return Ok(input.to_owned());
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while !rest.is_empty() {
        let next_claude = rest.split_once(CLAUDE_ROOT_PLACEHOLDER);
        let next_oms = rest.split_once(OMS_ROOT_PLACEHOLDER);
        let Some((prefix, after)) = (match (next_claude, next_oms) {
            (Some(claude), Some(oms)) => {
                if claude.0.len() <= oms.0.len() {
                    Some(claude)
                } else {
                    Some(oms)
                }
            }
            (found, None) | (None, found) => found,
        }) else {
            out.push_str(rest);
            break;
        };

        // Reject path-prefix smuggling such as `/etc/${CLAUDE_PLUGIN_ROOT}` or `../${CLAUDE_PLUGIN_ROOT}`.
        if let Some(prev_char) = prefix.chars().next_back() {
            if prev_char == '/' || prev_char == '\\' || prev_char == '.' {
                return Err(StoreError::MarketplaceQuarantineViolation {
                    plugin: plugin_label.to_owned(),
                    reason: "path-prefixed plugin root placeholder escape attempt rejected"
                        .to_owned(),
                });
            }
        }
        let opened_by_backtick = prefix.ends_with('`');
        out.push_str(prefix);

        let Some(&first_after) = after.as_bytes().first() else {
            out.push_str("assets");
            break;
        };
        if first_after == b'\\' || first_after == b'.' {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "invalid path separator or traversal immediately following plugin root placeholder in '{plugin_label}'"
                ),
            });
        }

        let Some(after_slash) = after.strip_prefix('/') else {
            // Standalone `${CLAUDE_PLUGIN_ROOT}` followed by whitespace or markdown punctuation.
            if is_prose_token_delimiter(first_after, opened_by_backtick) {
                out.push_str("assets");
                rest = after;
                continue;
            }
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: "unexpected characters concatenated directly onto plugin root placeholder"
                    .to_owned(),
            });
        };

        // Consume contiguous path token after `/`, stopping ONLY on safe whitespace / markdown
        // enclosing quotes (`'`, `"`, `)`, `]`, and closing `` ` `` iff opened by `` ` ``), NEVER
        // stopping early on shell metacharacters (`;`, `|`, `&`, `$`, `(`, `<`, `>`, `\`, `*`, `?`,
        // `{`, `}`, `!`, or unmated `` ` ``) so injected shell metacharacters fail closed!
        let token_end = after_slash
            .as_bytes()
            .iter()
            .position(|&byte| is_prose_token_delimiter(byte, opened_by_backtick))
            .unwrap_or(after_slash.len());

        if opened_by_backtick && after_slash.as_bytes().get(token_end) == Some(&b'`') {
            if let Some(&next_b) = after_slash.as_bytes().get(token_end + 1) {
                if !matches!(
                    next_b,
                    b' ' | b'\t' | b'\n' | b'\r' | b'.' | b',' | b':' | b')' | b']'
                ) {
                    return Err(StoreError::MarketplaceQuarantineViolation {
                        plugin: plugin_label.to_owned(),
                        reason: "suspicious backtick command-substitution sequence in plugin text"
                            .to_owned(),
                    });
                }
            }
        }

        let (raw_token, after_token) =
            after_slash.split_at_checked(token_end).ok_or_else(|| {
                StoreError::MarketplaceQuarantineViolation {
                    plugin: plugin_label.to_owned(),
                    reason: "plugin root path token does not end on a character boundary"
                        .to_owned(),
                }
            })?;
        // Allow a single trailing sentence period `.` ONLY when it is not `.` or `..` segment.
        let (rel_subpath, trailing_dot) = match raw_token.strip_suffix('.') {
            Some(stem) if !stem.is_empty() && !stem.ends_with('.') => (stem, "."),
            _ => (raw_token, ""),
        };

        if rel_subpath.is_empty() {
            out.push_str("assets");
            out.push_str(trailing_dot);
        } else {
            validate_safe_substituted_rel_path(rel_subpath, plugin_label)?;
            referenced_helpers.insert(rel_subpath.to_owned());
            out.push_str("assets/");
            out.push_str(rel_subpath);
            out.push_str(trailing_dot);
        }

        rest = after_token;
    }

    Ok(out)
}

fn is_prose_token_delimiter(byte: u8, allow_closing_backtick: bool) -> bool {
    matches!(
        byte,
        b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b')' | b']'
    ) || (allow_closing_backtick && byte == b'`')
}

pub(super) fn strip_plugin_root_placeholder_prefix(text: &str) -> Option<&str> {
    text.strip_prefix(CLAUDE_ROOT_PLACEHOLDER)
        .or_else(|| text.strip_prefix(OMS_ROOT_PLACEHOLDER))
}

pub(super) fn validate_safe_substituted_rel_path(
    rel_path: &str,
    plugin_label: &str,
) -> Result<(), StoreError> {
    reject_shell_metacharacters(rel_path, plugin_label, "substituted plugin path")?;
    if rel_path.chars().any(char::is_whitespace) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "whitespace is forbidden in substituted plugin relative path '{rel_path}'"
            ),
        });
    }
    validate_relative_path_with_kernel(rel_path, &[]).map_err(|err| {
        StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "substituted plugin path '{rel_path}' failed kernel lexical containment validation: {err}"
            ),
        }
    })?;
    Ok(())
}

pub(super) fn reject_shell_metacharacters(
    value: &str,
    plugin_label: &str,
    field_context: &str,
) -> Result<(), StoreError> {
    for ch in value.chars() {
        if ch.is_control()
            || matches!(
                ch,
                ';' | '|'
                    | '&'
                    | '$'
                    | '`'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '\''
                    | '"'
                    | '\\'
                    | '*'
                    | '?'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '!'
                    | '~'
                    | '#'
            )
        {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "forbidden shell metacharacter or control character {ch:?} in {field_context} ('{value}')"
                ),
            });
        }
    }
    Ok(())
}
