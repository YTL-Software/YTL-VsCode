use crate::syntax::{SyntaxNode, YtlKind};

pub fn field_name(field: &SyntaxNode) -> Option<String> {
    if !matches!(field.kind(), YtlKind::Field | YtlKind::ConstKeyword) {
        return None;
    }

    let mut names = field
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::FieldName)
        .map(|token| token.text().trim().to_string())
        .filter(|name| !name.is_empty());
    if field.kind() == YtlKind::ConstKeyword {
        names.last()
    } else {
        names.next()
    }
}

pub fn append_base_name(field: &SyntaxNode) -> Option<String> {
    prefixed_base_name(field, '+')
}

pub fn remove_base_name(field: &SyntaxNode) -> Option<String> {
    prefixed_base_name(field, '-')
}

fn prefixed_base_name(field: &SyntaxNode, prefix: char) -> Option<String> {
    let name = field_name(field)?;
    let base = name.strip_prefix(prefix)?.trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

pub fn declaration_is_array(field: &SyntaxNode) -> bool {
    let (_, raw_value) = split_typed_field(field);
    is_array_literal(&raw_value)
}

pub fn is_array_literal(raw_value: &str) -> bool {
    let raw_value = raw_value.trim();
    raw_value.starts_with('[') && raw_value.ends_with(']')
}

pub fn mutation_element_count(field: &SyntaxNode) -> usize {
    mutation_element_texts(field).len()
}

pub fn mutation_element_texts(field: &SyntaxNode) -> Vec<String> {
    let (_, raw_value) = split_typed_field(field);
    let raw_value = raw_value.trim();
    if raw_value.is_empty() {
        return Vec::new();
    }
    let values: Vec<String> = raw_value
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .map(|inner| {
            split_array_values(inner)
                .into_iter()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .collect()
        })
        .unwrap_or_else(|| vec![raw_value.to_string()]);
    values
}

pub fn split_array_values(inner: &str) -> Vec<&str> {
    let mut elements = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;

    for (index, ch) in inner.char_indices() {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && active_quote == '"' {
                escaped = true;
            } else if ch == active_quote {
                quote = None;
            }
            continue;
        }

        match ch {
            '"' | '\'' => quote = Some(ch),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            ',' | '\n' | '\r' if bracket_depth == 0 && paren_depth == 0 => {
                let element = &inner[start..index];
                if !element.trim().is_empty() {
                    elements.push(element);
                }
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }

    let tail = &inner[start..];
    if !tail.trim().is_empty() {
        elements.push(tail);
    }
    elements
}

pub fn removal_element_eq(left: &str, right: &str) -> bool {
    normalize_array_element(left) == normalize_array_element(right)
}

fn normalize_array_element(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return &trimmed[1..trimmed.len() - 1];
        }
    }
    trimmed
}

pub fn field_values(field: &SyntaxNode) -> Vec<String> {
    let mut value = String::new();
    let mut seen_name = false;

    for token in field
        .children_with_tokens()
        .filter_map(|element| element.into_token())
    {
        match token.kind() {
            YtlKind::FieldName if !seen_name => {
                seen_name = true;
            }
            YtlKind::FieldValue | YtlKind::Reference if seen_name => {
                value.push_str(token.text());
            }
            YtlKind::Whitespace if seen_name => {
                let text = token.text();
                if is_comment_text(text) {
                    break;
                }
                value.push_str(text);
            }
            _ => {}
        }
    }

    let trimmed = value
        .trim_start_matches([' ', '\t'])
        .trim_end_matches([' ', '\t', '\r', '\n']);
    if trimmed.is_empty() {
        Vec::new()
    } else {
        vec![trimmed.to_string()]
    }
}

fn is_comment_text(text: &str) -> bool {
    let trimmed = text.trim_start();
    crate::lexer::is_hash_comment_start(trimmed)
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
}

pub fn split_typed_values(values: &[String]) -> (Option<String>, String) {
    let joined = values.join(" ");
    let trimmed = joined.trim();

    if let Some(right) = trimmed.strip_prefix('>') {
        let right = right.trim();
        let mut parts = right.splitn(2, char::is_whitespace);
        let type_name = parts.next().unwrap_or("").trim();
        let value = parts.next().unwrap_or("").trim();
        (
            (!type_name.is_empty()).then(|| type_name.to_string()),
            value.to_string(),
        )
    } else {
        (None, trimmed.to_string())
    }
}

pub fn split_typed_field(field: &SyntaxNode) -> (Option<String>, String) {
    split_typed_values(&field_values(field))
}

pub fn field_explicit_type(field: &SyntaxNode) -> Option<String> {
    split_typed_field(field).0
}

pub fn find_scope_declaration(field: &SyntaxNode, base_name: &str) -> Option<SyntaxNode> {
    let parent = field.parent()?;
    parent.children().find(|child| {
        child.kind() == YtlKind::Field
            && child.text_range() != field.text_range()
            && field_name(child).as_deref() == Some(base_name)
    })
}

pub fn value_range(field: &SyntaxNode, raw_value: &str) -> rowan::TextRange {
    let raw_value = raw_value.trim();
    if !raw_value.is_empty() {
        let node_text = field.text().to_string();
        if let Some(index) = node_text.rfind(raw_value) {
            let start = field.text_range().start() + rowan::TextSize::from(index as u32);
            let end = start + rowan::TextSize::from(raw_value.len() as u32);
            return rowan::TextRange::new(start, end);
        }
    }
    field.text_range()
}
