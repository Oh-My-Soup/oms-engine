//! Targets of `include!` and `#[path]`, and the audited files that they name.

use std::collections::BTreeMap;

use oms_platform_fs_safe::names::may_be_same_name;

use super::{
    rust_lexer::{Token, decode_string_literal, group_body},
    source_tree::{is_ds_store, is_skipped_root_dir},
};
use crate::error::ProfileBuildError;

/// Deepest nesting of `cfg_attr`. Real code has one or two levels, and hostile code could use up
/// the stack.
const MAX_CFG_ATTR_DEPTH: usize = 16;

/// Collect the decoded target of every `include!("...")` and `#[path = "..."]`, including
/// `path` inside `cfg_attr`.
///
/// A target that is not one plain string literal is an error, because the audit cannot tell
/// which file rustc would open.
pub(super) fn extract_include_and_path_directives(
    tokens: &[Token<'_>],
) -> Result<Vec<String>, &'static str> {
    let mut found = Vec::new();
    let mut rest = tokens;
    while let [_, tail @ ..] = rest {
        match rest {
            [Token::Punct('#'), Token::Punct('['), attribute @ ..]
            | [
                Token::Punct('#'),
                Token::Punct('!'),
                Token::Punct('['),
                attribute @ ..,
            ] => {
                let attribute = group_body(attribute).ok_or("unclosed attribute")?;
                collect_path_attribute(attribute, MAX_CFG_ATTR_DEPTH, &mut found)?;
            }
            [
                Token::Ident {
                    name: "include", ..
                },
                Token::Punct('!'),
                Token::Punct('(' | '[' | '{'),
                arguments @ ..,
            ] => {
                let arguments = group_body(arguments).ok_or("unclosed `include!`")?;
                let ([Token::Str(text)] | [Token::Str(text), Token::Punct(',')]) = arguments else {
                    return Err("`include!` path is not one plain string literal");
                };
                found.push(decode_target(text)?);
            }
            // `include != value` is a comparison.
            [
                Token::Ident {
                    name: "include", ..
                },
                Token::Punct('!'),
                next @ ..,
            ] if next.first() != Some(&Token::Punct('=')) => {
                return Err("`include!` without its arguments");
            }
            // Outside `use`, `include as usize` is a cast.
            [Token::Ident { name: "use", .. }, ..] => {
                let renames_include = tail
                    .split(|token| *token == Token::Punct(';'))
                    .next()
                    .is_some_and(|item| {
                        item.windows(2).any(|pair| {
                            matches!(
                                pair,
                                [
                                    Token::Ident {
                                        name: "include",
                                        ..
                                    },
                                    Token::Ident { name: "as", .. },
                                ]
                            )
                        })
                    });
                if renames_include {
                    return Err("`include` renamed with `as`");
                }
            }
            _ => {}
        }
        rest = tail;
    }
    Ok(found)
}

/// Collect the target of a `path = "..."` attribute, also from inside `cfg_attr(predicate, ...)`,
/// which may be nested `levels_left` deep.
fn collect_path_attribute(
    attribute: &[Token<'_>],
    levels_left: usize,
    found: &mut Vec<String>,
) -> Result<(), &'static str> {
    match attribute {
        [
            Token::Ident { name: "path", .. },
            Token::Punct('='),
            value @ ..,
        ] => {
            let [Token::Str(text)] = value else {
                return Err("`path` attribute is not one plain string literal");
            };
            found.push(decode_target(text)?);
        }
        [
            Token::Ident {
                name: "cfg_attr", ..
            },
            Token::Punct('(' | '[' | '{'),
            arguments @ ..,
        ] => {
            let levels_left = levels_left
                .checked_sub(1)
                .ok_or("`cfg_attr` is nested too deeply")?;
            let arguments = group_body(arguments).ok_or("unclosed `cfg_attr`")?;
            let mut depth = 0usize;
            let items = arguments.split(|token| {
                match token {
                    Token::Punct('(' | '[' | '{') => depth = depth.saturating_add(1),
                    Token::Punct(')' | ']' | '}') => depth = depth.saturating_sub(1),
                    _ => {}
                }
                depth == 0 && *token == Token::Punct(',')
            });
            // The first item is the predicate.
            for item in items.skip(1) {
                collect_path_attribute(item, levels_left, found)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn decode_target(text: &str) -> Result<String, &'static str> {
    decode_string_literal(text).ok_or("malformed escape in a `path` or `include!` literal")
}

/// Returns `true` if the source declares a module named `target`.
///
/// In a source file next to `Cargo.toml` such a module loads from the build output directory,
/// which the crate walk skips. Where the file system ignores case, `mod TARGET;` does the same.
pub(super) fn declares_target_module(tokens: &[Token<'_>]) -> bool {
    tokens.windows(2).any(|pair| {
        matches!(
            pair,
            [
                Token::Ident { name: "mod", .. },
                Token::Ident { name, .. },
            ] if is_skipped_root_dir(name)
        )
    })
}

/// Returns `true` if a directive path would enter `target/` or `.git/` from the crate root.
pub(super) fn starts_in_skipped_dir(target_raw: &str) -> bool {
    let first = target_raw
        .split('/')
        .find(|segment| !segment.is_empty() && *segment != ".");
    first.is_some_and(is_skipped_root_dir)
}

/// Validate a `#[path = "..."]` or `include!("...")` target against `..` / absolute escape,
/// and return every audited file it can name.
///
/// The base directory depends on inline modules and, inside a macro, on the calling file.
/// Matching the end of each audited path covers every base directory. Names match if some file
/// system takes them for the same, for example without case, because the audit has to scan the file
/// that rustc then opens.
pub(super) fn resolve_and_validate_directive_target(
    source_rel: &str,
    target_raw: &str,
    merkle_files: &BTreeMap<String, Vec<u8>>,
    crate_name: &str,
) -> Result<Vec<String>, ProfileBuildError> {
    let refuse = |reason: &str| {
        ProfileBuildError::InvalidProfileSpec(format!(
            "directive path `{}` in `{source_rel}` of crate `{crate_name}` {reason}",
            target_raw.escape_debug()
        ))
    };
    if target_raw.is_empty()
        || target_raw.starts_with('/')
        || target_raw.starts_with('\\')
        || matches!(target_raw.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
    {
        return Err(refuse("escapes crate directory"));
    }
    // On Unix a backslash and a colon are part of a file name. On Windows a backslash separates
    // directories, and a colon starts the name of a data stream, which the audit does not see.
    if target_raw.contains(|ch: char| matches!(ch, '\\' | ':') || ch.is_control()) {
        return Err(refuse(
            "contains a backslash, a colon or a control character",
        ));
    }

    let mut clean_segments: Vec<&str> = Vec::new();
    for seg in target_raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(refuse("contains forbidden `..` traversal"));
        }
        clean_segments.push(seg);
    }
    if clean_segments.is_empty() {
        // `#[path = "."]` keeps the modules inside an inline module in the same directory.
        return Ok(Vec::new());
    }

    if clean_segments.iter().any(|segment| is_ds_store(segment)) {
        return Err(refuse("names a file that the audit skips"));
    }
    let may_name = |rel: &str| {
        let mut found = rel.rsplit('/');
        clean_segments.iter().rev().all(|wanted| {
            found
                .next()
                .is_some_and(|name| may_be_same_name(name, wanted))
        })
    };

    let resolved: Vec<String> = merkle_files
        .keys()
        .filter(|rel| may_name(rel))
        .cloned()
        .collect();
    // On an inline module the path names a directory, whose `.rs` files are all scanned.
    let names_directory = |rel: &str| {
        rel.match_indices('/')
            .any(|(end, _)| rel.get(..end).is_some_and(may_name))
    };
    if resolved.is_empty() && !merkle_files.keys().any(|rel| names_directory(rel)) {
        return Err(refuse("does not name an audited file"));
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcb_audit::rust_lexer::{RustEdition, tokenize};

    #[test]
    fn directives_skip_comments_strings_and_other_attributes() {
        let sample = r##"
//! #[path = "../a.rs"]
/* include!("../b.rs") */
const TEXT: &str = r#"#[path = "../c.rs"] include!("../d.rs")"#;
#[cfg_attr(all(), serde(path = "../e.rs"), doc = "x")]
#[cfg_attr(path = "../f.rs", allow(dead_code))]
#[path::helper]
struct Options { include: bool }
fn check(options: &Options, include: bool) -> bool {
    include != (options.include) && include as usize == 1 && include_str!("../g.txt").is_empty()
}
"##;
        let tokens = tokenize(sample, RustEdition::Edition2021OrLater).expect("tokenize sample");
        assert_eq!(extract_include_and_path_directives(&tokens), Ok(Vec::new()));
    }

    #[test]
    fn directives_built_by_a_macro_are_refused() {
        for source in [
            "macro_rules! m { ($file:literal) => { include!($file); } }",
            "macro_rules! m { ($file:literal) => { #[path = $file] mod a; } }",
            "use std::include as load;",
            "m!(include !);",
        ] {
            let tokens = tokenize(source, RustEdition::Edition2021OrLater).expect("tokenize macro");
            assert!(
                extract_include_and_path_directives(&tokens).is_err(),
                "{source}"
            );
        }
    }
}
