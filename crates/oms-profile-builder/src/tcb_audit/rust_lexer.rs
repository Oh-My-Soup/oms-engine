//! Rust tokenizer with the literal and comment boundaries of rustc.

/// Rust edition used when lexing source for TCB auditing.
///
/// Raw lifetimes (`'r#ident`) were introduced in Rust edition 2021. On earlier editions rustc
/// splits `'r#ident` into `'r`, `#`, and `ident`, which could hide macro calls or directives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RustEdition {
    /// Edition 2015, edition 2018, or any edition that cannot be confirmed to be 2021 or later.
    Before2021,
    /// Edition 2021 or later (`2021`, `2024`, ...).
    Edition2021OrLater,
}

/// One token of Rust source. The tokenizer drops whitespace and comments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Token<'src> {
    /// Identifier or keyword. A raw identifier is stored without its `r#`.
    Ident { name: &'src str, raw: bool },
    /// Source text of a `"..."` or `r"..."` literal without a suffix.
    Str(&'src str),
    /// Number, lifetime, or any other literal.
    Opaque,
    /// Any other character.
    Punct(char),
}

/// Split Rust source into tokens with the same literal and comment boundaries as rustc.
///
/// Source that rustc could split differently is an error, because code could hide in the difference.
pub(super) fn tokenize(src: &str, edition: RustEdition) -> Result<Vec<Token<'_>>, &'static str> {
    let mut rest = skip_shebang(src)?;
    let mut tokens = Vec::new();
    loop {
        rest = skip_trivia(rest)?;
        if rest.is_empty() {
            return Ok(tokens);
        }
        let (token, after) = next_token(rest, edition)?;
        tokens.push(token);
        rest = after;
    }
}

/// Skip a byte order mark and a `#!` line. `#![` starts an attribute, not a `#!` line.
fn skip_shebang(src: &str) -> Result<&str, &'static str> {
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    let mut rest = src;
    if let Some(line) = src.strip_prefix("#!") {
        let next = line.trim_start_matches(is_rust_whitespace);
        if next.starts_with("//") || next.starts_with("/*") {
            return Err("comment after a leading `#!`");
        }
        if !next.starts_with('[') {
            rest = line.split_once('\n').map_or("", |(_, after)| after);
        }
    }
    if rest
        .trim_start_matches(is_rust_whitespace)
        .starts_with("---")
    {
        return Err("frontmatter is not supported");
    }
    Ok(rest)
}

/// Skip whitespace, line comments and nested block comments.
fn skip_trivia(mut rest: &str) -> Result<&str, &'static str> {
    loop {
        rest = rest.trim_start_matches(is_rust_whitespace);
        if rest.starts_with("//") {
            rest = rest.split_once('\n').map_or("", |(_, after)| after);
        } else if let Some(body) = rest.strip_prefix("/*") {
            rest = skip_block_comment(body)?;
        } else {
            return Ok(rest);
        }
    }
}

fn skip_block_comment(mut body: &str) -> Result<&str, &'static str> {
    let mut depth = 1usize;
    while depth > 0 {
        if let Some(after) = body.strip_prefix("/*") {
            depth = depth.saturating_add(1);
            body = after;
        } else if let Some(after) = body.strip_prefix("*/") {
            depth = depth.saturating_sub(1);
            body = after;
        } else {
            let mut chars = body.chars();
            if chars.next().is_none() {
                return Err("unterminated block comment");
            }
            body = chars.as_str();
        }
    }
    Ok(body)
}

/// Read the token at the start of `rest`, which must not be empty or start with trivia.
fn next_token(rest: &str, edition: RustEdition) -> Result<(Token<'_>, &str), &'static str> {
    let word = word_prefix(rest);
    let after = rest.get(word.len()..).unwrap_or_default();
    if starts_with_digit(word) {
        return Ok((Token::Opaque, after));
    }
    let mut after_chars = after.chars();
    let next = after_chars.next();
    let tail = after_chars.as_str();
    match (word, next) {
        ("r" | "br" | "cr", Some('"' | '#')) => raw_token(rest, word, after),
        ("" | "b" | "c", Some('"')) => {
            let end = skip_escaped(tail, '"').ok_or("unterminated string literal")?;
            let token = if word.is_empty() {
                Token::Str(text_before(rest, end))
            } else {
                Token::Opaque
            };
            Ok(with_suffix(token, end))
        }
        ("" | "b", Some('\'')) => {
            if let Some(end) = skip_char_literal(tail) {
                return Ok(with_suffix(Token::Opaque, end));
            }
            if word.is_empty() {
                if let Some(after_raw) = tail.strip_prefix("r#") {
                    return raw_lifetime_token(after_raw, edition);
                }
            }
            let lifetime = word_prefix(tail);
            let end = tail.get(lifetime.len()..).unwrap_or_default();
            if word == "b" || lifetime.is_empty() || end.starts_with('\'') {
                return Err("malformed character literal");
            }
            Ok((Token::Opaque, end))
        }
        ("", Some(punct)) => Ok((Token::Punct(punct), tail)),
        _ => Ok((
            Token::Ident {
                name: word,
                raw: false,
            },
            after,
        )),
    }
}

/// Read a raw lifetime `'r#<ident>` (Edition 2021+), refusing every raw lifetime on earlier
/// editions where rustc splits `'r#ident` into `'r`, `#`, and `ident`.
fn raw_lifetime_token(
    after_raw: &str,
    edition: RustEdition,
) -> Result<(Token<'_>, &str), &'static str> {
    if edition == RustEdition::Before2021 {
        return Err("raw lifetimes require Rust edition 2021 or later");
    }
    let name = word_prefix(after_raw);
    if name.is_empty() || starts_with_digit(name) {
        return Err("malformed raw lifetime");
    }
    let end = after_raw.get(name.len()..).unwrap_or_default();
    if end.starts_with('\'') {
        return Err("malformed character literal");
    }
    // Reject non-ASCII identifiers (where `word_prefix` does not validate Unicode XID_Continue
    // boundaries) and string/character prefixes placed directly after `'r#...` with no separator.
    if !name.is_ascii()
        || (matches!(name, "r" | "br" | "cr" | "b" | "c") && end.starts_with(['"', '#', '\'']))
    {
        return Err("ambiguous raw lifetime");
    }
    Ok((Token::Opaque, end))
}

/// Read a raw identifier, or a raw string whose `prefix` is `r`, `br` or `cr`.
fn raw_token<'src>(
    rest: &'src str,
    prefix: &str,
    after_prefix: &'src str,
) -> Result<(Token<'src>, &'src str), &'static str> {
    let unhashed = after_prefix.trim_start_matches('#');
    let hashes = after_prefix.len().saturating_sub(unhashed.len());
    let Some(mut body) = unhashed.strip_prefix('"') else {
        let name = word_prefix(unhashed);
        if prefix == "r" && hashes == 1 && !name.is_empty() && !starts_with_digit(name) {
            let after = unhashed.get(name.len()..).unwrap_or_default();
            return Ok((Token::Ident { name, raw: true }, after));
        }
        return Err("malformed raw string literal");
    };
    let end = loop {
        let (_, tail) = body
            .split_once('"')
            .ok_or("unterminated raw string literal")?;
        if let Some((marks, end)) = tail.split_at_checked(hashes) {
            if marks.bytes().all(|byte| byte == b'#') {
                break end;
            }
        }
        body = tail;
    };
    let text = text_before(rest, end);
    // Before edition 2021 `cr"..."` is the word `cr` and an ordinary string, which can end elsewhere.
    if prefix == "cr" && (text.contains('\\') || text.matches('"').count() != 2) {
        return Err("raw C string that older editions read differently");
    }
    let token = if prefix == "r" {
        Token::Str(text)
    } else {
        Token::Opaque
    };
    Ok(with_suffix(token, end))
}

/// Skip a literal body with backslash escapes up to and including `quote`.
fn skip_escaped(mut body: &str, quote: char) -> Option<&str> {
    loop {
        let at = body.find(['\\', quote])?;
        let mut chars = body.get(at..)?.chars();
        if chars.next()? == quote {
            return Some(chars.as_str());
        }
        chars.next()?;
        body = chars.as_str();
    }
}

/// Skip a character literal whose opening quote was already read. `None` for a lifetime.
fn skip_char_literal(body: &str) -> Option<&str> {
    let mut chars = body.chars();
    match chars.next()? {
        '\\' => skip_escaped(body, '\''),
        '\'' => None,
        _ => chars.as_str().strip_prefix('\''),
    }
}

/// Add the literal suffix that rustc reads as part of the token, as in `"text"suffix`.
fn with_suffix<'src>(token: Token<'src>, after: &'src str) -> (Token<'src>, &'src str) {
    let suffix = word_prefix(after);
    if suffix.is_empty() || starts_with_digit(suffix) {
        return (token, after);
    }
    (Token::Opaque, after.get(suffix.len()..).unwrap_or_default())
}

/// The part of `whole` before `rest`, which must be the end of `whole`.
fn text_before<'src>(whole: &'src str, rest: &str) -> &'src str {
    whole
        .len()
        .checked_sub(rest.len())
        .and_then(|end| whole.get(..end))
        .unwrap_or_default()
}

/// The longest start of `text` made of identifier characters or digits.
fn word_prefix(text: &str) -> &str {
    let end = text
        .find(|ch: char| {
            let is_word = if ch.is_ascii() {
                ch == '_' || ch.is_ascii_alphanumeric()
            } else {
                !is_rust_whitespace(ch)
            };
            !is_word
        })
        .unwrap_or(text.len());
    text.get(..end).unwrap_or_default()
}

fn starts_with_digit(text: &str) -> bool {
    text.starts_with(|ch: char| ch.is_ascii_digit())
}

fn is_rust_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\t' | '\n'
            | '\u{b}'
            | '\u{c}'
            | '\r'
            | ' '
            | '\u{85}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// Decode the source text of a [`Token::Str`]. `None` for an escape that rustc rejects.
pub(super) fn decode_string_literal(text: &str) -> Option<String> {
    if let Some(raw) = text.strip_prefix('r') {
        let quoted = raw.trim_matches('#');
        return quoted
            .strip_prefix('"')?
            .strip_suffix('"')
            .map(str::to_owned);
    }
    let mut rest = text.strip_prefix('"')?.strip_suffix('"')?;
    let mut decoded = String::with_capacity(rest.len());
    while let Some((plain, escape)) = rest.split_once('\\') {
        decoded.push_str(plain);
        let mut chars = escape.chars();
        let kind = chars.next()?;
        rest = chars.as_str();
        let ch = match kind {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            '0' => '\0',
            '\\' | '\'' | '"' => kind,
            'x' => {
                let (digits, after) = rest.split_at_checked(2)?;
                rest = after;
                parse_hex_char(digits).filter(char::is_ascii)?
            }
            'u' => {
                let (digits, after) = rest.strip_prefix('{')?.split_once('}')?;
                rest = after;
                parse_hex_char(&digits.replace('_', ""))?
            }
            // rustc turns CRLF into LF first, so a CR here also ends the line.
            '\n' | '\r' => {
                rest = rest.trim_start_matches([' ', '\t', '\n', '\r']);
                continue;
            }
            _ => return None,
        };
        decoded.push(ch);
    }
    decoded.push_str(rest);
    Some(decoded)
}

fn parse_hex_char(digits: &str) -> Option<char> {
    // `from_str_radix` alone would also accept a leading `+`.
    if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    char::from_u32(u32::from_str_radix(digits, 16).ok()?)
}

/// The tokens of a group whose opening delimiter was already read. `None` if it is not closed.
pub(super) fn group_body<'tok, 'src>(tokens: &'tok [Token<'src>]) -> Option<&'tok [Token<'src>]> {
    split_group(tokens).map(|(body, _)| body)
}

/// Like [`group_body`], but also returns the tokens after the closing delimiter.
pub(super) fn split_group<'tok, 'src>(
    tokens: &'tok [Token<'src>],
) -> Option<(&'tok [Token<'src>], &'tok [Token<'src>])> {
    let mut depth = 1usize;
    let end = tokens.iter().position(|token| {
        match token {
            Token::Punct('(' | '[' | '{') => depth = depth.saturating_add(1),
            Token::Punct(')' | ']' | '}') => depth = depth.saturating_sub(1),
            _ => {}
        }
        depth == 0
    })?;
    let (body, rest) = tokens.split_at_checked(end)?;
    Some((body, rest.split_first()?.1))
}

/// Returns `true` if `word` appears as an identifier or keyword.
pub(super) fn has_word(tokens: &[Token<'_>], word: &str) -> bool {
    tokens
        .iter()
        .any(|token| matches!(token, Token::Ident { name, .. } if *name == word))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcb_audit::unsafe_tokens::{
        contains_crate_forbid_unsafe, contains_unsafe_keyword_token,
    };

    #[test]
    fn literals_end_where_rustc_ends_them() {
        // Each literal holds or looks like it holds a quote. `unsafe` after it is real code.
        for literal in [
            r#"'"'"#,
            r"'\''",
            r"b'\''",
            r"'\u{2____________________2}'",
            r##"r#"a"b"#"##,
            r#"r"\""#,
            r#""\"""#,
            r#"br"\""#,
            // `r` is the suffix of the first string, so the second one has escapes.
            r#""x"r"\"""#,
            // Before edition 2021 this is the word `ab` and the lifetime `'c`.
            "ab'c",
            "r#r",
            "/* /* \" */ */",
        ] {
            let source = format!("m!({literal}); fn f() {{ unsafe {{}} }} // \" '");
            let tokens =
                tokenize(&source, RustEdition::Edition2021OrLater).expect("tokenize literal");
            assert!(contains_unsafe_keyword_token(&tokens), "{literal}");
        }
    }

    #[test]
    fn first_line_cannot_hide_the_code_after_it() {
        for first_line in ["#!/usr/bin/env \"", "\u{feff}#!/usr/bin/env r#\"", "#! '"] {
            let source = format!("{first_line}\nunsafe {{}}\n");
            let tokens = tokenize(&source, RustEdition::Edition2021OrLater)
                .expect("tokenize shebang source");
            assert!(contains_unsafe_keyword_token(&tokens), "{first_line}");
        }
        assert!(contains_crate_forbid_unsafe(
            &tokenize("#!\n[forbid(unsafe_code)]", RustEdition::Edition2021OrLater)
                .expect("tokenize attribute")
        ));
    }

    #[test]
    fn tokenizer_refuses_source_it_cannot_split_like_rustc() {
        for source in [
            "/* /* */",
            "\"open",
            "r#\"open\"",
            "'ab'",
            "b'ab'",
            "br##x",
            r#"cr"\""#,
            "#!/* c */[forbid(unsafe_code)]",
            "---\n\"\n---\n",
            "'r#",
            "'r#\"",
            "'r##",
            "'r#1",
            "b'r#type",
            "'r#type'x'",
            r#"m!('r#r"\""); unsafe {} // ""#,
            r##"m!('r#r#"a"); unsafe {} // "#"##,
            r#"m!('r#br"\""); unsafe {} // ""#,
            r#"m!('r#cr"\""); unsafe {} // ""#,
            r#"m!('r#b"a"); unsafe {}"#,
            r#"m!('r#c"a"); unsafe {}"#,
            "m!('r#b'a'); unsafe {}",
            "m!('r#caf\u{e9});",
        ] {
            for edition in [RustEdition::Before2021, RustEdition::Edition2021OrLater] {
                assert!(tokenize(source, edition).is_err(), "{edition:?} {source}");
            }
        }

        // Before edition 2021, every raw lifetime splits into `'r`, `#`, and an arbitrary ident
        // (including crate-local macro names), so every raw lifetime must be refused.
        for source in [
            "fn f<'r#type>(input: &'r#type str) -> &'r#type str { input }",
            "helper::rest!('r#load!{target});",
            "m!('r#unsafe);",
            "m!('r#unsafe_code);",
            "m!('r#target);",
            "m!('r#TARGET);",
            "m!('r#concat_idents);",
            "m!('r#decl_macro);",
            "m!('r#macro_attr);",
            "m!('r#macro_derive);",
            "m!('r#macro_metavar_expr);",
            "m!('r#macro_metavar_expr_concat);",
        ] {
            assert!(
                tokenize(source, RustEdition::Before2021).is_err(),
                "pre-2021 edition must reject raw lifetime in `{source}`"
            );
        }
    }

    #[test]
    fn raw_lifetimes_preserve_following_tokens_and_directives() {
        let source = r#"
#![forbid(unsafe_code)]
#[path = "sub.rs"]
pub fn with_raw_lifetime<'r#type, 'r#async>(input: &'r#type str) -> &'r#type str {
    let _ = unsafe { input };
    input
}
"#;
        assert!(tokenize(source, RustEdition::Before2021).is_err());
        let tokens = tokenize(source, RustEdition::Edition2021OrLater)
            .expect("tokenize valid raw lifetimes");
        assert!(contains_crate_forbid_unsafe(&tokens));
        assert!(contains_unsafe_keyword_token(&tokens));
        let directives =
            crate::tcb_audit::source_directives::extract_include_and_path_directives(&tokens)
                .expect("extract directives after raw lifetimes");
        assert_eq!(directives, vec!["sub.rs"]);
    }

    #[test]
    fn string_literals_decode_like_rustc() {
        for (literal, expected) in [
            (r#""\x2e\u{2_e}/a""#, Some("../a")),
            ("\"a\\\n   /b\"", Some("a/b")),
            ("\"a\\\r\n\t/b\"", Some("a/b")),
            (r#""\n\t\r\0\\\'\"""#, Some("\n\t\r\0\\'\"")),
            (r##"r#"\x2e"#"##, Some(r"\x2e")),
            (r#""\x+1""#, None),
            (r#""\xff""#, None),
            (r#""\u{110000}""#, None),
            (r#""\q""#, None),
        ] {
            assert_eq!(
                decode_string_literal(literal).as_deref(),
                expected,
                "{literal}"
            );
        }
    }
}
