//! Pure-Rust indentation-aware and flow YAML subset parser (`YAML -> Value`).

use std::{
    iter::{Copied, Enumerate, Peekable},
    slice,
};

use oms_provider_openai::OpenAiError;
use serde_json::{Map, Number, Value};

/// Deepest nesting of mappings and sequences. The parser calls itself for each level, so a file
/// without this limit could use up the stack.
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone)]
struct YamlLine {
    line_no: usize,
    indent: usize,
    content: String,
}

/// Parse an indentation-structured (and/or inline flow) YAML document into a [`serde_json::Value`].
///
/// Supports nested mappings, block sequences (`- scalar`, `- key: val`, indentless sequences),
/// inline flow sequences (`[...]`) and flow mappings (`{...}`), quoted strings with escapes,
/// unquoted strings containing colons (e.g. URLs and `provider/model:effort`), booleans, nulls,
/// integers/floats, and `#` comments. Block scalars (`|`, `|-`, `>`, `>-`) keep the relative
/// indentation of deeper lines, but blank lines and `#` comments inside them are dropped.
///
/// Collections may be nested up to 64 levels deep.
///
/// Never echoes raw line contents in error messages so malformed secret lines cannot leak.
pub fn parse_yaml_to_json(yaml_src: &str) -> Result<Value, OpenAiError> {
    parse_yaml_to_json_inner(yaml_src, false)
}

/// Variant of [`parse_yaml_to_json`] that rejects duplicate mapping keys fail-closed (`CS-34`).
pub(crate) fn parse_yaml_to_json_unique_keys(yaml_src: &str) -> Result<Value, OpenAiError> {
    parse_yaml_to_json_inner(yaml_src, true)
}

fn parse_yaml_to_json_inner(yaml_src: &str, reject_duplicates: bool) -> Result<Value, OpenAiError> {
    let src = yaml_src.strip_prefix('\u{feff}').unwrap_or(yaml_src);
    let normalized = src.replace("\r\n", "\n").replace('\r', "\n");

    let mut lines: Vec<YamlLine> = Vec::new();
    for (line_no, raw_line) in (1usize..).zip(normalized.split('\n')) {
        let without_comment = strip_yaml_comment(raw_line);
        if without_comment.trim().is_empty() {
            continue;
        }

        let content = without_comment.trim_start_matches(' ');
        if content.starts_with('\t') {
            return Err(OpenAiError::InvalidConfig(format!(
                "YAML tab indentation is not permitted at line {line_no}"
            )));
        }
        let indent = without_comment.len().saturating_sub(content.len());
        let content = content.trim_end();
        if indent == 0 && (content == "---" || content == "...") {
            continue;
        }
        lines.push(YamlLine {
            line_no,
            indent,
            content: content.to_owned(),
        });
    }

    let Some(first_line) = lines.first() else {
        return Ok(Value::Object(Map::new()));
    };

    let mut pos = 0usize;
    let first_indent = first_line.indent;
    let root = parse_yaml_block(&lines, &mut pos, first_indent, 0, reject_duplicates)?;
    if let Some(trailing) = lines.get(pos) {
        return Err(OpenAiError::InvalidConfig(format!(
            "unexpected trailing YAML content at line {}",
            trailing.line_no
        )));
    }
    Ok(root)
}

/// The bytes of a line outside quoted strings, each with its position.
///
/// A quote starts a string only where a value or key can start. Inside plain text it is an
/// ordinary character, as in `name: Bob's model # local`.
struct Unquoted<'src> {
    bytes: Peekable<Enumerate<Copied<slice::Iter<'src, u8>>>>,
    previous: Option<u8>,
    at_value_start: bool,
    /// The quote that ends the current string.
    open_quote: Option<u8>,
}

impl<'src> Unquoted<'src> {
    fn new(text: &'src str) -> Self {
        Self {
            bytes: text.as_bytes().iter().copied().enumerate().peekable(),
            previous: None,
            at_value_start: true,
            open_quote: None,
        }
    }

    fn next_is(&mut self, wanted: u8) -> bool {
        self.bytes.next_if(|&(_, byte)| byte == wanted).is_some()
    }
}

impl Iterator for Unquoted<'_> {
    type Item = (usize, u8);

    fn next(&mut self) -> Option<(usize, u8)> {
        loop {
            let (index, byte) = self.bytes.next()?;
            let open_quote = self.open_quote;
            match open_quote {
                Some(b'"') if byte == b'\\' => {
                    // The escaped character cannot end the string.
                    self.bytes.next();
                }
                // `''` is one quote inside a single-quoted string.
                Some(quote) if byte == quote && (quote == b'"' || !self.next_is(quote)) => {
                    self.open_quote = None;
                    self.previous = Some(byte);
                    self.at_value_start = false;
                }
                Some(_) => {}
                None if self.at_value_start && matches!(byte, b'"' | b'\'') => {
                    self.open_quote = Some(byte);
                }
                None => {
                    self.at_value_start = match byte {
                        b'[' | b'{' | b',' => true,
                        b' ' | b'\t' => self.at_value_start || self.previous == Some(b':'),
                        // The marker of a sequence item.
                        b'-' => self.at_value_start && matches!(self.bytes.peek(), Some((_, b' '))),
                        _ => false,
                    };
                    self.previous = Some(byte);
                    return Some((index, byte));
                }
            }
        }
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut after_space = true;
    let mut next_index = 0usize;
    for (index, byte) in Unquoted::new(line) {
        // A comment needs a space before it. A quoted string directly before it is no space.
        if byte == b'#' && after_space && index == next_index {
            return line.get(..index).unwrap_or(line).trim_end();
        }
        after_space = matches!(byte, b' ' | b'\t');
        next_index = index.saturating_add(1);
    }
    line.trim_end()
}

/// The level below `depth`, or an error at the limit.
fn nested(depth: usize, line_no: usize) -> Result<usize, OpenAiError> {
    depth
        .checked_add(1)
        .filter(|level| *level <= MAX_DEPTH)
        .ok_or_else(|| {
            OpenAiError::InvalidConfig(format!(
                "YAML collections are nested more than {MAX_DEPTH} levels deep at line {line_no}"
            ))
        })
}

fn parse_yaml_block(
    lines: &[YamlLine],
    pos: &mut usize,
    expected_indent: usize,
    depth: usize,
    reject_duplicates: bool,
) -> Result<Value, OpenAiError> {
    let Some(first) = lines
        .get(*pos)
        .filter(|line| line.indent >= expected_indent)
    else {
        return Ok(Value::Null);
    };
    let depth = nested(depth, first.line_no)?;
    if strip_yaml_seq_marker(&first.content).is_some() {
        parse_yaml_sequence(lines, pos, first.indent, depth, reject_duplicates)
    } else if split_yaml_mapping_line(&first.content, first.line_no)?.is_some() {
        parse_yaml_mapping(lines, pos, first.indent, depth, reject_duplicates)
    } else {
        *pos = pos.saturating_add(1);
        parse_yaml_scalar_or_flow(&first.content, first.line_no, depth, reject_duplicates)
    }
}

fn parse_yaml_mapping(
    lines: &[YamlLine],
    pos: &mut usize,
    map_indent: usize,
    depth: usize,
    reject_duplicates: bool,
) -> Result<Value, OpenAiError> {
    let mut map = Map::new();

    while let Some(line) = lines.get(*pos) {
        if line.indent < map_indent {
            break;
        }
        if line.indent > map_indent {
            return Err(OpenAiError::InvalidConfig(format!(
                "unexpected YAML indentation inside mapping at line {}",
                line.line_no
            )));
        }
        if strip_yaml_seq_marker(&line.content).is_some() {
            break;
        }

        let Some((key, val_str)) = split_yaml_mapping_line(&line.content, line.line_no)? else {
            return Err(OpenAiError::InvalidConfig(format!(
                "expected YAML `key: value` entry at line {}",
                line.line_no
            )));
        };
        let line_no = line.line_no;
        *pos = pos.saturating_add(1);

        let val = resolve_yaml_rhs_value(
            lines,
            pos,
            map_indent,
            val_str,
            line_no,
            depth,
            reject_duplicates,
        )?;
        if reject_duplicates && map.contains_key(&key) {
            return Err(OpenAiError::InvalidConfig(format!(
                "duplicate YAML mapping key at line {line_no}"
            )));
        }
        map.insert(key, val);
    }

    Ok(Value::Object(map))
}

fn parse_yaml_sequence(
    lines: &[YamlLine],
    pos: &mut usize,
    seq_indent: usize,
    depth: usize,
    reject_duplicates: bool,
) -> Result<Value, OpenAiError> {
    let mut arr = Vec::new();

    while let Some(line) = lines.get(*pos) {
        if line.indent < seq_indent {
            break;
        }
        if line.indent > seq_indent {
            return Err(OpenAiError::InvalidConfig(format!(
                "unexpected YAML indentation inside sequence at line {}",
                line.line_no
            )));
        }

        let Some((offset, rest)) = strip_yaml_seq_marker(&line.content) else {
            break;
        };
        let item_col = line.indent.saturating_add(offset);
        let line_no = line.line_no;
        let rest_owned = rest.to_owned();
        *pos = pos.saturating_add(1);

        if rest_owned.is_empty() {
            if let Some(child) = lines.get(*pos).filter(|next| next.indent > seq_indent) {
                let child_indent = child.indent;
                arr.push(parse_yaml_block(
                    lines,
                    pos,
                    child_indent,
                    depth,
                    reject_duplicates,
                )?);
            } else {
                arr.push(Value::Null);
            }
            continue;
        }

        if let Some((first_key, first_val_str)) = split_yaml_mapping_line(&rest_owned, line_no)? {
            let mut item_map = Map::new();
            let depth = nested(depth, line_no)?;
            let first_val = resolve_yaml_rhs_value(
                lines,
                pos,
                item_col,
                first_val_str,
                line_no,
                depth,
                reject_duplicates,
            )?;
            item_map.insert(first_key, first_val);

            if let Some(sibling) = lines.get(*pos).filter(|next| next.indent > seq_indent) {
                let sibling_indent = sibling.indent;
                let rest_obj =
                    parse_yaml_mapping(lines, pos, sibling_indent, depth, reject_duplicates)?;
                if let Value::Object(more) = rest_obj {
                    for (key, value) in more {
                        if reject_duplicates && item_map.contains_key(&key) {
                            return Err(OpenAiError::InvalidConfig(format!(
                                "duplicate YAML mapping key in sequence item at line {line_no}"
                            )));
                        }
                        item_map.insert(key, value);
                    }
                }
            }
            arr.push(Value::Object(item_map));
        } else {
            arr.push(parse_yaml_scalar_or_flow(
                &rest_owned,
                line_no,
                depth,
                reject_duplicates,
            )?);
        }
    }

    Ok(Value::Array(arr))
}

fn resolve_yaml_rhs_value(
    lines: &[YamlLine],
    pos: &mut usize,
    parent_indent: usize,
    val_str: &str,
    line_no: usize,
    depth: usize,
    reject_duplicates: bool,
) -> Result<Value, OpenAiError> {
    if matches!(val_str, "|" | "|-" | ">" | ">-") {
        let folded = val_str.starts_with('>');
        let keep_trailing = !val_str.ends_with('-');
        let mut joined = String::new();
        let mut block_indent: Option<usize> = None;
        let mut prev_extra_spaces = 0usize;

        while let Some(bl) = lines.get(*pos).filter(|next| next.indent > parent_indent) {
            let base = *block_indent.get_or_insert(bl.indent);
            let extra_spaces = bl.indent.saturating_sub(base);
            if !joined.is_empty() {
                // YAML does not fold the line breaks around a more-indented line.
                let folds = folded && extra_spaces == 0 && prev_extra_spaces == 0;
                joined.push(if folds { ' ' } else { '\n' });
            }
            joined.extend(std::iter::repeat_n(' ', extra_spaces));
            joined.push_str(&bl.content);
            prev_extra_spaces = extra_spaces;
            *pos = pos.saturating_add(1);
        }
        if keep_trailing && !joined.is_empty() {
            joined.push('\n');
        }
        return Ok(Value::String(joined));
    }

    if !val_str.is_empty() {
        return parse_yaml_scalar_or_flow(val_str, line_no, depth, reject_duplicates);
    }

    if let Some(next) = lines.get(*pos) {
        if next.indent > parent_indent {
            return parse_yaml_block(lines, pos, next.indent, depth, reject_duplicates);
        }
        if next.indent == parent_indent && strip_yaml_seq_marker(&next.content).is_some() {
            return parse_yaml_sequence(
                lines,
                pos,
                parent_indent,
                nested(depth, line_no)?,
                reject_duplicates,
            );
        }
    }

    Ok(Value::Null)
}

/// The text of a sequence item, and its offset from the `-`.
fn strip_yaml_seq_marker(content: &str) -> Option<(usize, &str)> {
    let after_dash = content.strip_prefix('-')?;
    if !after_dash.is_empty() && !after_dash.starts_with(' ') {
        return None;
    }
    let item = after_dash.trim_start_matches(' ');
    Some((content.len().saturating_sub(item.len()), item))
}

/// The value after the `:` at the start of `rest`, if a space or the end of the line follows it.
fn strip_yaml_colon(rest: &str) -> Option<&str> {
    let value = rest.strip_prefix(':')?;
    (value.is_empty() || value.starts_with([' ', '\t'])).then(|| value.trim())
}

fn split_yaml_mapping_line(
    content: &str,
    line_no: usize,
) -> Result<Option<(String, &str)>, OpenAiError> {
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') || trimmed.starts_with('{') {
        return Ok(None);
    }

    let quoted = if trimmed.starts_with('"') {
        Some(parse_double_quoted_prefix(trimmed, line_no)?)
    } else if trimmed.starts_with('\'') {
        Some(parse_single_quoted_prefix(trimmed, line_no)?)
    } else {
        None
    };
    if let Some((key, after_key)) = quoted {
        return Ok(strip_yaml_colon(after_key.trim_start()).map(|value| (key, value)));
    }

    let mut bracket_depth = 0usize;
    for (index, byte) in Unquoted::new(trimmed) {
        match byte {
            b'[' | b'{' => bracket_depth = bracket_depth.saturating_add(1),
            b']' | b'}' => bracket_depth = bracket_depth.saturating_sub(1),
            b':' if bracket_depth == 0 => {
                let (key, rest) = trimmed.split_at_checked(index).unwrap_or((trimmed, ""));
                let key = key.trim();
                if let Some(value) = strip_yaml_colon(rest).filter(|_| !key.is_empty()) {
                    return Ok(Some((key.to_owned(), value)));
                }
            }
            _ => {}
        }
    }

    Ok(None)
}

/// The items of a flow collection between `open` and `close`. `None` if `scalar` is not one.
fn flow_items<'src>(
    scalar: &'src str,
    (open, close): (char, char),
    kind: &str,
    line_no: usize,
) -> Result<Option<impl Iterator<Item = &'src str>>, OpenAiError> {
    let Some(rest) = scalar.strip_prefix(open) else {
        return Ok(None);
    };
    let inner = rest.strip_suffix(close).ok_or_else(|| {
        OpenAiError::InvalidConfig(format!(
            "unclosed YAML flow {kind} `{open}...{close}` at line {line_no}"
        ))
    })?;
    let parts = split_top_level_commas(inner, line_no)?;
    Ok(Some(
        parts
            .into_iter()
            .map(str::trim)
            .filter(|part| !part.is_empty()),
    ))
}

fn parse_yaml_scalar_or_flow(
    raw: &str,
    line_no: usize,
    depth: usize,
    reject_duplicates: bool,
) -> Result<Value, OpenAiError> {
    let scalar = raw.trim();
    if scalar.is_empty()
        || scalar == "~"
        || scalar == "null"
        || scalar == "Null"
        || scalar == "NULL"
    {
        return Ok(Value::Null);
    }
    if scalar == "true" || scalar == "True" || scalar == "TRUE" {
        return Ok(Value::Bool(true));
    }
    if scalar == "false" || scalar == "False" || scalar == "FALSE" {
        return Ok(Value::Bool(false));
    }

    if scalar.starts_with('"') {
        let (parsed, rest) = parse_double_quoted_prefix(scalar, line_no)?;
        if !rest.trim().is_empty() {
            return Err(OpenAiError::InvalidConfig(format!(
                "unexpected trailing characters after double-quoted YAML string at line {line_no}"
            )));
        }
        return Ok(Value::String(parsed));
    }

    if scalar.starts_with('\'') {
        let (parsed, rest) = parse_single_quoted_prefix(scalar, line_no)?;
        if !rest.trim().is_empty() {
            return Err(OpenAiError::InvalidConfig(format!(
                "unexpected trailing characters after single-quoted YAML string at line {line_no}"
            )));
        }
        return Ok(Value::String(parsed));
    }

    if let Some(parts) = flow_items(scalar, ('[', ']'), "sequence", line_no)? {
        let depth = nested(depth, line_no)?;
        let items = parts
            .map(|part| parse_yaml_scalar_or_flow(part, line_no, depth, reject_duplicates))
            .collect::<Result<_, _>>()?;
        return Ok(Value::Array(items));
    }

    if let Some(parts) = flow_items(scalar, ('{', '}'), "mapping", line_no)? {
        let depth = nested(depth, line_no)?;
        let mut obj = Map::new();
        for part in parts {
            let Some((key, v_raw)) = split_yaml_mapping_line(part, line_no)? else {
                return Err(OpenAiError::InvalidConfig(format!(
                    "invalid `key: value` inside YAML flow mapping at line {line_no}"
                )));
            };
            if reject_duplicates && obj.contains_key(&key) {
                return Err(OpenAiError::InvalidConfig(format!(
                    "duplicate YAML flow mapping key at line {line_no}"
                )));
            }
            obj.insert(
                key,
                parse_yaml_scalar_or_flow(v_raw, line_no, depth, reject_duplicates)?,
            );
        }
        return Ok(Value::Object(obj));
    }

    // Numeric literals (avoiding leading-zero ambiguity like `0123`).
    let stripped_num = scalar.strip_prefix('-').unwrap_or(scalar);
    let has_leading_zero_ambiguity =
        stripped_num.len() > 1 && stripped_num.starts_with('0') && !stripped_num.starts_with("0.");
    if !has_leading_zero_ambiguity {
        if let Ok(unsigned) = scalar.parse::<u64>() {
            return Ok(Value::Number(Number::from(unsigned)));
        }
        if let Ok(i) = scalar.parse::<i64>() {
            return Ok(Value::Number(Number::from(i)));
        }
        if scalar.contains('.') {
            if let Ok(float) = scalar.parse::<f64>() {
                if let Some(num) = Number::from_f64(float) {
                    return Ok(Value::Number(num));
                }
            }
        }
    }

    Ok(Value::String(scalar.to_owned()))
}

fn split_top_level_commas(inner: &str, line_no: usize) -> Result<Vec<&str>, OpenAiError> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut unquoted = Unquoted::new(inner);
    for (index, byte) in &mut unquoted {
        match byte {
            b'[' | b'{' => depth = depth.saturating_add(1),
            b']' | b'}' => {
                depth = depth.checked_sub(1).ok_or_else(|| {
                    OpenAiError::InvalidConfig(format!(
                        "mismatched closing bracket in YAML flow collection at line {line_no}"
                    ))
                })?;
            }
            b',' if depth == 0 => {
                parts.extend(inner.get(start..index));
                start = index.saturating_add(1);
            }
            _ => {}
        }
    }

    if unquoted.open_quote.is_some() || depth != 0 {
        return Err(OpenAiError::InvalidConfig(format!(
            "unterminated quote or nested collection in YAML flow value at line {line_no}"
        )));
    }
    parts.extend(inner.get(start..));
    Ok(parts)
}

/// Decode the double-quoted string at the start of `input`, and return the text after it.
fn parse_double_quoted_prefix(input: &str, line_no: usize) -> Result<(String, &str), OpenAiError> {
    let error = |problem: &str| OpenAiError::InvalidConfig(format!("{problem} at line {line_no}"));
    let mut chars = input
        .strip_prefix('"')
        .ok_or_else(|| error("expected opening double quote"))?
        .chars();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Ok((out, chars.as_str())),
            '\\' => {
                let esc = chars
                    .next()
                    .ok_or_else(|| error("unterminated escape in double-quoted YAML string"))?;
                out.push(match esc {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    '0' => '\0',
                    'u' => {
                        let (hex, rest) = chars
                            .as_str()
                            .split_at_checked(4)
                            .filter(|(hex, _)| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
                            .ok_or_else(|| {
                                error("invalid or incomplete \\uXXXX escape in YAML string")
                            })?;
                        chars = rest.chars();
                        u32::from_str_radix(hex, 16)
                            .ok()
                            .and_then(char::from_u32)
                            .ok_or_else(|| error("invalid Unicode scalar in YAML string"))?
                    }
                    other => other,
                });
            }
            _ => out.push(ch),
        }
    }
    Err(error("unterminated double-quoted YAML string"))
}

/// Decode the single-quoted string at the start of `input`, and return the text after it.
fn parse_single_quoted_prefix(input: &str, line_no: usize) -> Result<(String, &str), OpenAiError> {
    let error = |problem: &str| OpenAiError::InvalidConfig(format!("{problem} at line {line_no}"));
    let mut rest = input
        .strip_prefix('\'')
        .ok_or_else(|| error("expected opening single quote"))?;
    let mut out = String::new();
    while let Some((text, after)) = rest.split_once('\'') {
        out.push_str(text);
        let Some(after_pair) = after.strip_prefix('\'') else {
            return Ok((out, after));
        };
        out.push('\'');
        rest = after_pair;
    }
    Err(error("unterminated single-quoted YAML string"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_quote_inside_plain_text_does_not_hide_a_comment() {
        for (source, expected) in [
            ("k: Bob's model # local", json!({ "k": "Bob's model" })),
            ("k: rock 'n roll # x", json!({ "k": "rock 'n roll" })),
            ("k: 'it''s # one' # two", json!({ "k": "it's # one" })),
            (r##"k: "a\"# b" # two"##, json!({ "k": "a\"# b" })),
            ("- 'a # b' # c", json!(["a # b"])),
            ("k: a#b", json!({ "k": "a#b" })),
            (
                "k: ['a, b', c's, d] # e",
                json!({ "k": ["a, b", "c's", "d"] }),
            ),
        ] {
            assert_eq!(parse_yaml_to_json(source).unwrap(), expected, "{source}");
        }
    }

    #[test]
    fn deep_nesting_is_an_error() {
        let flow = |levels: usize| format!("k: {}{}", "[".repeat(levels), "]".repeat(levels));
        assert!(parse_yaml_to_json(&flow(MAX_DEPTH - 1)).is_ok());
        assert!(parse_yaml_to_json(&flow(MAX_DEPTH)).is_err());
        assert!(parse_yaml_to_json(&flow(200_000)).is_err());

        let mut block = String::new();
        for level in 0..2_000 {
            block.push_str(&" ".repeat(level));
            block.push_str("k:\n");
        }
        assert!(parse_yaml_to_json(&block).is_err());
    }

    /// Every cut of a document, and every document with one character replaced, gives a value or
    /// an error that does not repeat the key.
    #[test]
    fn damaged_documents_neither_panic_nor_leak_the_key() {
        let key = "sk-damaged-0123456789";
        let source = format!(
            "a: {{ apiKey: \"{key}\", 'é': [1, -2.5, \"\\u00e9\"] }} # é\n- x\nb:\n  - apiKey: '{key}'\n    c: |-\n      é\n"
        );
        for (index, ch) in source.char_indices() {
            let (head, tail) = source.split_at(index);
            let rest = tail.strip_prefix(ch).unwrap();
            let mut damaged = vec![head.to_owned(), tail.to_owned()];
            damaged.extend(
                ['"', '\'', '\\', '[', '}', ':', '-', '#', '\n', '\t', 'é']
                    .map(|other| format!("{head}{other}{rest}")),
            );
            for document in damaged {
                if let Err(error) = parse_yaml_to_json(&document) {
                    assert!(!error.to_string().contains("0123"), "{error}");
                }
            }
        }
    }
}
