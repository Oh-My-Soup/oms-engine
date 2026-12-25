//! Checks for `unsafe` and the `unsafe_code` lint in tokenized source.

use super::rust_lexer::{RustEdition, Token, split_group, tokenize};

/// Check whether a raw Rust expression string contains an `unsafe` token or `allow(unsafe_code)`,
/// or cannot be split into tokens.
pub(crate) fn expr_contains_unsafe(expr: &str) -> bool {
    let Ok(tokens) = tokenize(expr, RustEdition::Before2021) else {
        return true;
    };
    contains_unsafe_keyword_token(&tokens) || contains_allow_or_expect_unsafe(&tokens)
}

/// Returns `true` if the source starts with inner attributes that include `#![forbid(unsafe_code)]`.
///
/// The same attribute inside a nested module does not cover the crate, so later tokens do not count.
pub(super) fn contains_crate_forbid_unsafe(tokens: &[Token<'_>]) -> bool {
    let mut rest = tokens;
    while let [
        Token::Punct('#'),
        Token::Punct('!'),
        Token::Punct('['),
        tail @ ..,
    ] = rest
    {
        let Some((attribute, after)) = split_group(tail) else {
            return false;
        };
        if let [
            Token::Ident { name: "forbid", .. },
            Token::Punct('('),
            lints @ ..,
            Token::Punct(')'),
        ] = attribute
        {
            let forbids = lints
                .split(|token| *token == Token::Punct(','))
                .any(|lint| {
                    matches!(
                        lint,
                        [Token::Ident {
                            name: "unsafe_code",
                            ..
                        }]
                    )
                });
            if forbids {
                return true;
            }
        }
        rest = after;
    }
    false
}

/// Returns `true` if `allow(...unsafe_code...)` or `expect(...unsafe_code...)` appears.
pub(super) fn contains_allow_or_expect_unsafe(tokens: &[Token<'_>]) -> bool {
    let mut rest = tokens;
    while let [_, tail @ ..] = rest {
        if let [
            Token::Ident {
                name: "allow" | "expect",
                ..
            },
            Token::Punct('('),
            lints @ ..,
        ] = rest
        {
            let overrides = lints
                .iter()
                .take_while(|token| **token != Token::Punct(')'))
                .any(|token| {
                    matches!(
                        token,
                        Token::Ident {
                            name: "unsafe_code",
                            ..
                        }
                    )
                });
            if overrides {
                return true;
            }
        }
        rest = tail;
    }
    false
}

/// Returns `true` if the keyword `unsafe` (not `r#unsafe` or `my_unsafe_var`) appears.
pub(super) fn contains_unsafe_keyword_token(tokens: &[Token<'_>]) -> bool {
    tokens.contains(&Token::Ident {
        name: "unsafe",
        raw: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexer_ignores_comments_lifetimes_char_quotes_and_raw_strings() {
        let sample = r###"
//! Doc comment mentioning `unsafe` and `#![allow(unsafe_code)]`
/* Outer block comment /* nested unsafe { ptr::read() } */ still comment */
#![forbid(missing_debug_implementations, unsafe_code)]

pub fn tricky<'a, 'static_like>(input: &'a str) -> &'a str {
    let quote_char = '"';
    let fake_unsafe_str = "unsafe { do_bad() }";
    let raw_str = r#"#![allow(unsafe_code)] unsafe fn nope() {}"#;
    let byte_str = br##"unsafe"##;
    let unsafe_prefixed_ident = 42usize;
    let _ = (quote_char, fake_unsafe_str, raw_str, byte_str, unsafe_prefixed_ident);
    input
}
"###;
        let tokens = tokenize(sample, RustEdition::Edition2021OrLater).expect("tokenize sample");
        assert!(contains_crate_forbid_unsafe(&tokens));
        assert!(!contains_allow_or_expect_unsafe(&tokens));
        assert!(!contains_unsafe_keyword_token(&tokens));
    }

    #[test]
    fn lexer_detects_real_unsafe_and_allow_unsafe_code() {
        let sample = r"
#[expect(unsafe_code)]
pub unsafe fn raw_fn() {}
";
        let tokens = tokenize(sample, RustEdition::Edition2021OrLater).expect("tokenize sample");
        assert!(!contains_crate_forbid_unsafe(&tokens));
        assert!(contains_allow_or_expect_unsafe(&tokens));
        assert!(contains_unsafe_keyword_token(&tokens));
    }
}
