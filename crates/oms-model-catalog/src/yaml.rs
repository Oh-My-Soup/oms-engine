//! Pure-Rust indentation-aware and flow YAML subset parser (`YAML -> Value`).

use oms_provider_openai::OpenAiError;
use serde_json::{Map, Number, Value};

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
/// Never echoes raw line contents in error messages so malformed secret lines cannot leak.
pub fn parse_yaml_to_json(yaml_src: &str) -> Result<Value, OpenAiError> {
    let src = yaml_src.strip_prefix('\u{feff}').unwrap_or(yaml_src);
    let normalized = src.replace("\r\n", "\n").replace('\r', "\n");

    let mut lines: Vec<YamlLine> = Vec::new();
    for (idx, raw_line) in normalized.split('\n').enumerate() {
        let line_no = idx + 1;
        let without_comment = strip_yaml_comment(raw_line);
        if without_comment.trim().is_empty() {
            continue;
        }

        let mut indent = 0usize;
        for byte in without_comment.bytes() {
            if byte == b' ' {
                indent += 1;
            } else if byte == b'\t' {
                return Err(OpenAiError::InvalidConfig(format!(
                    "YAML tab indentation is not permitted at line {line_no}"
                )));
            } else {
                break;
            }
        }

        let content = without_comment.trim_start_matches(' ').trim_end();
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
    let root = parse_yaml_block(&lines, &mut pos, first_indent)?;
    if let Some(trailing) = lines.get(pos) {
        return Err(OpenAiError::InvalidConfig(format!(
            "unexpected trailing YAML content at line {}",
            trailing.line_no
        )));
    }
    Ok(root)
}

#[expect(
    clippy::string_slice,
    reason = "`i` is the position of an ASCII `#`, so it is a char boundary"
)]
fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0usize;

    while let Some(&byte) = bytes.get(i) {
        if in_double {
            if byte == b'\\' {
                i += 2;
                continue;
            }
            if byte == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if byte == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }

        match byte {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'#' if i == 0 || matches!(bytes.get(i - 1), Some(b' ' | b'\t')) => {
                return line[..i].trim_end();
            }
            _ => {}
        }
        i += 1;
    }

    line.trim_end()
}

fn parse_yaml_block(
    lines: &[YamlLine],
    pos: &mut usize,
    expected_indent: usize,
) -> Result<Value, OpenAiError> {
    let Some(first) = lines
        .get(*pos)
        .filter(|line| line.indent >= expected_indent)
    else {
        return Ok(Value::Null);
    };
    if strip_yaml_seq_marker(&first.content).is_some() {
        parse_yaml_sequence(lines, pos, first.indent)
    } else if split_yaml_mapping_line(&first.content, first.line_no)?.is_some() {
        parse_yaml_mapping(lines, pos, first.indent)
    } else {
        *pos += 1;
        parse_yaml_scalar_or_flow(&first.content, first.line_no)
    }
}

fn parse_yaml_mapping(
    lines: &[YamlLine],
    pos: &mut usize,
    map_indent: usize,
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
        *pos += 1;

        let val = resolve_yaml_rhs_value(lines, pos, map_indent, val_str, line_no)?;
        map.insert(key, val);
    }

    Ok(Value::Object(map))
}

fn parse_yaml_sequence(
    lines: &[YamlLine],
    pos: &mut usize,
    seq_indent: usize,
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
        let item_col = line.indent + offset;
        let line_no = line.line_no;
        let rest_owned = rest.to_owned();
        *pos += 1;

        if rest_owned.is_empty() {
            if let Some(child) = lines.get(*pos).filter(|next| next.indent > seq_indent) {
                let child_indent = child.indent;
                arr.push(parse_yaml_block(lines, pos, child_indent)?);
            } else {
                arr.push(Value::Null);
            }
            continue;
        }

        if let Some((first_key, first_val_str)) = split_yaml_mapping_line(&rest_owned, line_no)? {
            let mut item_map = Map::new();
            let first_val = resolve_yaml_rhs_value(lines, pos, item_col, first_val_str, line_no)?;
            item_map.insert(first_key, first_val);

            if let Some(sibling) = lines.get(*pos).filter(|next| next.indent > seq_indent) {
                let sibling_indent = sibling.indent;
                let rest_obj = parse_yaml_mapping(lines, pos, sibling_indent)?;
                if let Value::Object(more) = rest_obj {
                    for (key, value) in more {
                        item_map.insert(key, value);
                    }
                }
            }
            arr.push(Value::Object(item_map));
        } else {
            arr.push(parse_yaml_scalar_or_flow(&rest_owned, line_no)?);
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
            *pos += 1;
        }
        if keep_trailing && !joined.is_empty() {
            joined.push('\n');
        }
        return Ok(Value::String(joined));
    }

    if !val_str.is_empty() {
        return parse_yaml_scalar_or_flow(val_str, line_no);
    }

    if let Some(next) = lines.get(*pos) {
        if next.indent > parent_indent {
            return parse_yaml_block(lines, pos, next.indent);
        }
        if next.indent == parent_indent && strip_yaml_seq_marker(&next.content).is_some() {
            return parse_yaml_sequence(lines, pos, parent_indent);
        }
    }

    Ok(Value::Null)
}

fn strip_yaml_seq_marker(content: &str) -> Option<(usize, &str)> {
    if content == "-" {
        return Some((1, ""));
    }
    if let Some(after_dash) = content.strip_prefix('-') {
        if after_dash.starts_with(' ') {
            let trimmed = after_dash.trim_start_matches(' ');
            let spaces = after_dash.len() - trimmed.len();
            return Some((1 + spaces, trimmed));
        }
    }
    None
}

#[expect(
    clippy::string_slice,
    reason = "`consumed` is returned by the quoted-prefix parsers on a char boundary, and `i` is the position of an ASCII `:`"
)]
fn split_yaml_mapping_line(
    content: &str,
    line_no: usize,
) -> Result<Option<(String, &str)>, OpenAiError> {
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') || trimmed.starts_with('{') {
        return Ok(None);
    }

    if trimmed.starts_with('"') {
        let (key, consumed) = parse_double_quoted_prefix(trimmed, line_no)?;
        let after_key = trimmed[consumed..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            if after_colon.is_empty() || after_colon.starts_with([' ', '\t']) {
                return Ok(Some((key, after_colon.trim())));
            }
        }
        return Ok(None);
    }

    if trimmed.starts_with('\'') {
        let (key, consumed) = parse_single_quoted_prefix(trimmed, line_no)?;
        let after_key = trimmed[consumed..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            if after_colon.is_empty() || after_colon.starts_with([' ', '\t']) {
                return Ok(Some((key, after_colon.trim())));
            }
        }
        return Ok(None);
    }

    let bytes = trimmed.as_bytes();
    let mut bracket_depth = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0usize;

    while let Some(&byte) = bytes.get(i) {
        if in_double {
            if byte == b'\\' {
                i += 2;
                continue;
            }
            if byte == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if byte == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }

        match byte {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'[' | b'{' => bracket_depth += 1,
            b']' | b'}' => bracket_depth = bracket_depth.saturating_sub(1),
            b':' if bracket_depth == 0 => {
                let followed_by_space_or_eol =
                    matches!(bytes.get(i + 1), None | Some(b' ' | b'\t'));
                if followed_by_space_or_eol && i > 0 {
                    let key = trimmed[..i].trim().to_owned();
                    let val = trimmed[i + 1..].trim();
                    if !key.is_empty() {
                        return Ok(Some((key, val)));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    Ok(None)
}

#[expect(
    clippy::string_slice,
    reason = "`consumed` is returned by the quoted-prefix parsers on a char boundary"
)]
fn parse_yaml_scalar_or_flow(raw: &str, line_no: usize) -> Result<Value, OpenAiError> {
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
        let (parsed, consumed) = parse_double_quoted_prefix(scalar, line_no)?;
        if !scalar[consumed..].trim().is_empty() {
            return Err(OpenAiError::InvalidConfig(format!(
                "unexpected trailing characters after double-quoted YAML string at line {line_no}"
            )));
        }
        return Ok(Value::String(parsed));
    }

    if scalar.starts_with('\'') {
        let (parsed, consumed) = parse_single_quoted_prefix(scalar, line_no)?;
        if !scalar[consumed..].trim().is_empty() {
            return Err(OpenAiError::InvalidConfig(format!(
                "unexpected trailing characters after single-quoted YAML string at line {line_no}"
            )));
        }
        return Ok(Value::String(parsed));
    }

    if scalar.starts_with('[') {
        let inner = scalar
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .ok_or_else(|| {
                OpenAiError::InvalidConfig(format!(
                    "unclosed YAML flow sequence `[...]` at line {line_no}"
                ))
            })?;
        let parts = split_top_level_commas(inner, line_no)?;
        let mut items = Vec::with_capacity(parts.len());
        for part in parts {
            let pt = part.trim();
            if pt.is_empty() {
                continue;
            }
            items.push(parse_yaml_scalar_or_flow(pt, line_no)?);
        }
        return Ok(Value::Array(items));
    }

    if scalar.starts_with('{') {
        let inner = scalar
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .ok_or_else(|| {
                OpenAiError::InvalidConfig(format!(
                    "unclosed YAML flow mapping `{{...}}` at line {line_no}"
                ))
            })?;
        let parts = split_top_level_commas(inner, line_no)?;
        let mut obj = Map::new();
        for part in parts {
            let pt = part.trim();
            if pt.is_empty() {
                continue;
            }
            let Some((key, v_raw)) = split_yaml_mapping_line(pt, line_no)? else {
                return Err(OpenAiError::InvalidConfig(format!(
                    "invalid `key: value` inside YAML flow mapping at line {line_no}"
                )));
            };
            obj.insert(key, parse_yaml_scalar_or_flow(v_raw, line_no)?);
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

#[expect(
    clippy::string_slice,
    reason = "`start` and `i` are adjacent to ASCII commas or the string ends, so they are char boundaries"
)]
fn split_top_level_commas(inner: &str, line_no: usize) -> Result<Vec<&str>, OpenAiError> {
    let bytes = inner.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0usize;

    while let Some(&byte) = bytes.get(i) {
        if in_double {
            if byte == b'\\' {
                i += 2;
                continue;
            }
            if byte == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if byte == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }

        match byte {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                if depth == 0 {
                    return Err(OpenAiError::InvalidConfig(format!(
                        "mismatched closing bracket in YAML flow collection at line {line_no}"
                    )));
                }
                depth -= 1;
            }
            b',' if depth == 0 => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }

    if in_double || in_single || depth != 0 {
        return Err(OpenAiError::InvalidConfig(format!(
            "unterminated quote or nested collection in YAML flow value at line {line_no}"
        )));
    }
    parts.push(&inner[start..]);
    Ok(parts)
}

fn parse_double_quoted_prefix(input: &str, line_no: usize) -> Result<(String, usize), OpenAiError> {
    let mut chars = input.char_indices();
    if chars.next().map(|(_, ch)| ch) != Some('"') {
        return Err(OpenAiError::InvalidConfig(format!(
            "expected opening double quote at line {line_no}"
        )));
    }
    let mut out = String::new();
    while let Some((idx, ch)) = chars.next() {
        if ch == '"' {
            return Ok((out, idx + 1));
        }
        if ch == '\\' {
            let Some((_, esc)) = chars.next() else {
                return Err(OpenAiError::InvalidConfig(format!(
                    "unterminated escape in double-quoted YAML string at line {line_no}"
                )));
            };
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '0' => out.push('\0'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        let Some((_, hc)) = chars.next() else {
                            return Err(OpenAiError::InvalidConfig(format!(
                                "incomplete \\uXXXX escape in YAML string at line {line_no}"
                            )));
                        };
                        hex.push(hc);
                    }
                    let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                        OpenAiError::InvalidConfig(format!(
                            "invalid \\uXXXX hex escape in YAML string at line {line_no}"
                        ))
                    })?;
                    let decoded = char::from_u32(code).ok_or_else(|| {
                        OpenAiError::InvalidConfig(format!(
                            "invalid Unicode scalar in YAML string at line {line_no}"
                        ))
                    })?;
                    out.push(decoded);
                }
                other => {
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    Err(OpenAiError::InvalidConfig(format!(
        "unterminated double-quoted YAML string at line {line_no}"
    )))
}

fn parse_single_quoted_prefix(input: &str, line_no: usize) -> Result<(String, usize), OpenAiError> {
    if !input.starts_with('\'') {
        return Err(OpenAiError::InvalidConfig(format!(
            "expected opening single quote at line {line_no}"
        )));
    }
    let mut out = String::new();
    let mut i = 1usize;
    while let Some(ch) = input.get(i..).and_then(|rest| rest.chars().next()) {
        let ch_len = ch.len_utf8();
        if ch == '\'' {
            if input.as_bytes().get(i + 1) == Some(&b'\'') {
                out.push('\'');
                i += 2;
                continue;
            }
            return Ok((out, i + 1));
        }
        out.push(ch);
        i += ch_len;
    }
    Err(OpenAiError::InvalidConfig(format!(
        "unterminated single-quoted YAML string at line {line_no}"
    )))
}
