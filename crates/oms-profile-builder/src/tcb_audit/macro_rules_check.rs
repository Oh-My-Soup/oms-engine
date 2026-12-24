//! Refuses `macro_rules!` macros that could build a file-loading directive.

use std::collections::BTreeSet;

use super::{
    rust_lexer::{Token, group_body, has_word, split_group},
    source_tree::is_skipped_root_dir,
};

/// Unstable features that let a macro create a word, or read items outside a macro call.
pub(super) const REFUSED_MACRO_FEATURES: &[&str] = &[
    "concat_idents",
    "decl_macro",
    "macro_attr",
    "macro_derive",
    "macro_metavar_expr",
    "macro_metavar_expr_concat",
];

/// Find a word in a macro of this crate that could become part of a file-loading directive.
///
/// A macro can join its fragments in any order, so the check does not follow the expansion.
/// `macro_rules!` cannot create a word. A directive built by a macro of this crate therefore needs
/// `include`, `path` or `target` in the output of a macro or in the arguments of a macro call.
pub(super) fn find_macro_built_directive(
    sources: &[Vec<Token<'_>>],
    root_file_loads: bool,
) -> Option<&'static str> {
    if sources.iter().any(|tokens| {
        REFUSED_MACRO_FEATURES
            .iter()
            .any(|feature| has_word(tokens, feature))
    }) {
        return Some("it uses an unstable macro feature");
    }

    let mut names: BTreeSet<&str> = BTreeSet::new();
    for window in sources.iter().flat_map(|tokens| tokens.windows(3)) {
        if let [
            Token::Ident {
                name: "macro_rules",
                ..
            },
            Token::Punct('!'),
            Token::Ident { name, .. },
        ]
        | [
            _,
            Token::Ident { name: "as", .. },
            Token::Ident { name, .. },
        ] = window
        {
            names.insert(*name);
        }
    }

    let mut texts = Vec::new();
    for tokens in sources {
        if let Err(reason) = collect_macro_texts(tokens, &names, false, &mut texts) {
            return Some(reason);
        }
    }
    // With an unknown macro name, any call may reach a macro of this crate. rustc compares names
    // in Unicode normal form C, so the same name can also be written with other characters.
    let unknown_names = texts.iter().any(|text| text.can_emit("macro_rules"))
        || (texts
            .iter()
            .any(|text| text.receives("use", &names) || text.has_variable_use())
            && texts
                .iter()
                .any(|text| text.receives("as", &names) || text.has_variable_rename()))
        || sources
            .iter()
            .flatten()
            .any(|token| matches!(token, Token::Ident { name, .. } if !name.is_ascii()));
    if unknown_names {
        texts.clear();
        for tokens in sources {
            if let Err(reason) = collect_macro_texts(tokens, &names, true, &mut texts) {
                return Some(reason);
            }
        }
    }

    if root_file_loads
        && texts
            .iter()
            .any(|text| text.can_emit_any(is_skipped_root_dir))
    {
        return Some(
            "the word `target` in a macro could load a module from `target/`, which the audit skips",
        );
    }
    // Without macro variables a macro only repeats its own directives, which are checked above.
    if !sources
        .iter()
        .any(|tokens| tokens.contains(&Token::Punct('$')))
    {
        return None;
    }
    if texts.iter().any(|text| text.can_emit("include")) {
        return Some("the word `include` in a macro could load a file that the audit cannot see");
    }
    if texts.iter().any(|text| text.can_emit("path")) {
        return Some("the word `path` in a macro could load a file that the audit cannot see");
    }
    None
}

/// Tokens that a macro of this crate can receive or write.
struct MacroText<'tok, 'src> {
    /// Output side of a `macro_rules!` rule, or the arguments of a macro call.
    tokens: &'tok [Token<'src>],
    /// Input side of the same rule. `None` for the arguments of a call.
    matcher: Option<&'tok [Token<'src>]>,
}

impl MacroText<'_, '_> {
    /// Returns `true` if `word` appears other than as a variable of this rule.
    ///
    /// rustc replaces a declared variable. It passes an undeclared `$path` on as `$` and `path`.
    fn can_emit(&self, word: &str) -> bool {
        self.can_emit_any(|name| name == word)
    }

    /// Like [`Self::can_emit`], for any word that `wanted` accepts.
    fn can_emit_any(&self, wanted: impl Fn(&str) -> bool) -> bool {
        self.tokens.iter().enumerate().any(|(index, token)| {
            matches!(token, Token::Ident { name, .. } if wanted(name))
                && !self.is_declared_variable(index, *token)
        })
    }

    fn is_declared_variable(&self, index: usize, token: Token<'_>) -> bool {
        let Some([before @ .., Token::Punct('$')]) = self.tokens.get(..index) else {
            return false;
        };
        // `$$path` writes `$path`.
        before.last() != Some(&Token::Punct('$'))
            && self.matcher.is_some_and(|matcher| {
                matcher.windows(3).any(|window| {
                    matches!(
                        window,
                        [Token::Punct('$'), variable, Token::Punct(':')] if *variable == token
                    )
                })
            })
    }

    /// Returns `true` for an output with a `use` item that contains a variable. Any other `use`
    /// item in the output shows its new name directly after `as`.
    fn has_variable_use(&self) -> bool {
        let mut rest = self.tokens;
        while let [first, tail @ ..] = rest {
            if matches!(first, Token::Ident { name: "use", .. }) {
                let end = tail
                    .iter()
                    .position(|token| *token == Token::Punct(';'))
                    .unwrap_or(tail.len());
                if tail.get(..end).is_some_and(|item| {
                    item.windows(2)
                        .any(|pair| starts_variable(pair.first(), pair.get(1)))
                }) {
                    return true;
                }
            }
            rest = tail;
        }
        false
    }

    /// Returns `true` if a variable follows the word `as`.
    fn has_variable_rename(&self) -> bool {
        self.tokens.windows(3).any(|window| {
            matches!(window, [Token::Ident { name: "as", .. }, ..])
                && starts_variable(window.get(1), window.get(2))
        })
    }

    /// Returns `true` if a macro of this crate can receive `word` as an argument here.
    fn receives(&self, word: &str, names: &BTreeSet<&str>) -> bool {
        if self.matcher.is_none() {
            return has_word(self.tokens, word);
        }
        let mut rest = self.tokens;
        while let [_, tail @ ..] = rest {
            let arguments = match rest {
                [
                    Token::Ident { name, .. },
                    Token::Punct('!'),
                    Token::Punct('(' | '[' | '{'),
                    body @ ..,
                ] if names.contains(name) => Some(body),
                // The macro name, and even its `!`, can come from a variable or a repetition.
                [
                    Token::Punct('$'),
                    Token::Ident { .. },
                    Token::Punct('!'),
                    Token::Punct('(' | '[' | '{'),
                    body @ ..,
                ]
                | [
                    Token::Punct('$'),
                    Token::Ident { .. },
                    Token::Punct('(' | '[' | '{'),
                    body @ ..,
                ]
                | [
                    Token::Punct('*' | '+' | '?'),
                    Token::Punct('!'),
                    Token::Punct('(' | '[' | '{'),
                    body @ ..,
                ]
                | [
                    Token::Punct('*' | '+' | '?'),
                    Token::Punct('(' | '[' | '{'),
                    body @ ..,
                ] => Some(body),
                _ => None,
            };
            if arguments.is_some_and(|body| has_word(group_body(body).unwrap_or(body), word)) {
                return true;
            }
            rest = tail;
        }
        false
    }
}

/// Returns `true` if two adjacent tokens start a macro variable or repetition, but not `$crate`.
fn starts_variable(first: Option<&Token<'_>>, second: Option<&Token<'_>>) -> bool {
    first == Some(&Token::Punct('$')) && !matches!(second, Some(Token::Ident { name: "crate", .. }))
}

/// Collect the output of every `macro_rules!` rule, and the arguments of calls to the macros in
/// `names`, or of all macro calls.
///
/// The input side of a rule is only compared with other tokens and never written.
fn collect_macro_texts<'tok, 'src>(
    tokens: &'tok [Token<'src>],
    names: &BTreeSet<&str>,
    every_call: bool,
    texts: &mut Vec<MacroText<'tok, 'src>>,
) -> Result<(), &'static str> {
    let mut rest = tokens;
    while let [_, tail @ ..] = rest {
        match rest {
            [
                Token::Ident {
                    name: "macro_rules",
                    ..
                },
                Token::Punct('!'),
                Token::Ident { .. },
                Token::Punct('(' | '[' | '{'),
                body @ ..,
            ] => {
                let (definition, after) = split_group(body).ok_or("unclosed `macro_rules!`")?;
                let rules =
                    split_macro_rules(definition).ok_or("unsupported rule in `macro_rules!`")?;
                texts.extend(rules);
                // Calls and definitions inside the output are part of the collected rules.
                rest = after;
                continue;
            }
            [
                Token::Ident { name, .. },
                Token::Punct('!'),
                Token::Punct('(' | '[' | '{'),
                body @ ..,
            ] if every_call || names.contains(name) => texts.push(MacroText {
                tokens: group_body(body).unwrap_or(body),
                matcher: None,
            }),
            _ => {}
        }
        rest = tail;
    }
    Ok(())
}

/// Split a `macro_rules!` body into the input and output side of each rule. `None` if a part of it
/// is not a plain `(...) => {...}` rule.
fn split_macro_rules<'tok, 'src>(body: &'tok [Token<'src>]) -> Option<Vec<MacroText<'tok, 'src>>> {
    let mut rules = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let [Token::Punct('(' | '[' | '{'), tail @ ..] = rest else {
            return None;
        };
        let (matcher, after_matcher) = split_group(tail)?;
        let [
            Token::Punct('='),
            Token::Punct('>'),
            Token::Punct('(' | '[' | '{'),
            tail @ ..,
        ] = after_matcher
        else {
            return None;
        };
        let (tokens, after_rule) = split_group(tail)?;
        rules.push(MacroText {
            tokens,
            matcher: Some(matcher),
        });
        rest = match after_rule {
            [Token::Punct(';'), after @ ..] => after,
            [] => &[],
            _ => return None,
        };
    }
    Some(rules)
}
