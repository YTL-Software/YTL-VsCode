use crate::cst_validator::offset_to_position;
use crate::references::ReferenceIndex;
use std::fs;
use std::path::{Path, PathBuf};
use tower_lsp_server::ls_types::{
    Command, CompletionItem, CompletionItemKind, CompletionTextEdit, Documentation,
    InsertTextFormat, MarkupContent, MarkupKind, Position, Range, TextEdit, Uri,
};
use ytl_core::append;
use ytl_core::lexer::{TokenKind, tokenize};
use ytl_core::locales::Locale;
use ytl_core::symbols::{collect_all_blocks, get_fields_from_block, get_parents};
use ytl_core::syntax::{SyntaxNode, YtlKind};
use ytl_core::templates::TEMPLATE_TYPES;
use ytl_core::utils::resolve_path;
use ytl_core::validators::STRICT_TYPES;

fn template_type_description<'a>(name: &str, locale: &'a Locale) -> &'a str {
    match name {
        "string" => &locale.template_type_string,
        "int" => &locale.template_type_int,
        "float" => &locale.template_type_float,
        "bool" => &locale.template_type_bool,
        "range" => &locale.template_type_range,
        "percentage" => &locale.template_type_percentage,
        "vec2" => &locale.template_type_vec2,
        "vec3" => &locale.template_type_vec3,
        "ipv4" => &locale.strict_type_ipv4,
        "ipv4.port" => &locale.strict_type_ipv4_port,
        "ipv6" => &locale.strict_type_ipv6,
        "ipv6.port" => &locale.strict_type_ipv6_port,
        "cidr" => &locale.strict_type_cidr,
        "cidr.port" => &locale.strict_type_cidr_port,
        "mac" => &locale.strict_type_mac,
        "uuid" => &locale.strict_type_uuid,
        "port" => &locale.strict_type_port,
        "email" => &locale.strict_type_email,
        "url" => &locale.strict_type_url,
        "regex" => &locale.strict_type_regex,
        _ => "",
    }
}

fn collect_type_completions(
    current_line: &str,
    char_pos: usize,
    types: &[(&str, &str)],
    locale: &Locale,
) -> Option<Vec<CompletionItem>> {
    let end = utf16_to_byte_offset(current_line, char_pos);
    let before = &current_line[..end];

    let arrow_idx = before.rfind('>')?;
    let prefix = &before[..arrow_idx];

    // Игнорируем `>` внутри строк и комментариев.
    if prefix.matches('"').count() % 2 == 1 || prefix.matches('\'').count() % 2 == 1 {
        return None;
    }
    if prefix.contains("//") || prefix.contains('#') {
        return None;
    }
    if prefix.trim().is_empty() {
        return None;
    }

    let after = &before[arrow_idx + 1..];
    let after_trim = after.trim();
    if after_trim.chars().any(|c| c.is_whitespace()) {
        return None;
    }

    // `> ipv4 ` — тип уже введён, идёт значение, а не имя типа.
    let ends_with_space = after.chars().last().map_or(false, |c| c.is_whitespace());
    if ends_with_space
        && !after_trim.is_empty()
        && types
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(after_trim))
    {
        return None;
    }

    let lower = after_trim.to_ascii_lowercase();
    let mut items = Vec::new();
    for (name, example) in types {
        if !lower.is_empty() && !name.to_ascii_lowercase().starts_with(&lower) {
            continue;
        }
        items.push(CompletionItem {
            label: (*name).to_string(),
            kind: Some(CompletionItemKind::KEYWORD),
            detail: Some(template_type_description(name, locale).to_string()),
            documentation: Some(Documentation::MarkupContent(MarkupContent {
                kind: MarkupKind::Markdown,
                value: locale.completion_example.replacen("{}", example, 1),
            })),
            insert_text: Some((*name).to_string()),
            ..Default::default()
        });
    }

    if items.is_empty() { None } else { Some(items) }
}

pub fn template_type_completions_at(
    current_line: &str,
    char_pos: usize,
    locale: &Locale,
) -> Option<Vec<CompletionItem>> {
    collect_type_completions(current_line, char_pos, TEMPLATE_TYPES, locale)
}

pub fn field_type_completions_at(
    current_line: &str,
    char_pos: usize,
    locale: &Locale,
) -> Option<Vec<CompletionItem>> {
    collect_type_completions(current_line, char_pos, STRICT_TYPES, locale)
}

#[allow(dead_code)]
pub fn type_completions_at(
    current_line: &str,
    char_pos: usize,
    locale: &Locale,
) -> Option<Vec<CompletionItem>> {
    let cursor = utf16_to_byte_offset(current_line, char_pos);
    if inside_template_params(current_line, cursor) {
        template_type_completions_at(current_line, char_pos, locale)
    } else {
        field_type_completions_at(current_line, char_pos, locale)
    }
}

/// Returns true when the cursor is inside the parameter list of a
/// `Template Name(...)` declaration, including incomplete declarations.
fn inside_template_params(text: &str, cursor: usize) -> bool {
    let mut stack: Vec<usize> = Vec::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut line_comment = false;
    let mut block_comment = false;

    let bytes = text.as_bytes();
    let mut prev = '\0';
    for (idx, ch) in text[..cursor.min(text.len())].char_indices() {
        if line_comment {
            if ch == '\n' {
                line_comment = false;
            }
            prev = ch;
            continue;
        }
        if block_comment {
            if prev == '*' && ch == '/' {
                block_comment = false;
            }
            prev = ch;
            continue;
        }
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            prev = ch;
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '#' if idx == 0 || bytes[idx - 1].is_ascii_whitespace() => line_comment = true,
            '/' if prev == '/' => line_comment = true,
            '/' if prev == '*' => block_comment = true,
            '(' => stack.push(idx),
            ')' => {
                stack.pop();
            }
            _ => {}
        }
        prev = ch;
    }

    let Some(&open) = stack.last() else {
        return false;
    };

    let before = text[..open].trim_end();
    let name_end = before.len();
    let name_start = before
        .char_indices()
        .rev()
        .take_while(|(_, ch)| ch.is_alphanumeric() || *ch == '_')
        .last()
        .map(|(idx, _)| idx)
        .unwrap_or(name_end);
    if name_start == name_end {
        return false;
    }

    let before_name = before[..name_start].trim_end();
    before_name
        .split_whitespace()
        .last()
        .is_some_and(|word| word == "Template")
}

fn utf16_to_byte_offset(line: &str, utf16_offset: usize) -> usize {
    let mut utf16 = 0usize;
    for (byte_idx, ch) in line.char_indices() {
        if utf16 >= utf16_offset {
            return byte_idx;
        }
        utf16 += ch.len_utf16();
    }
    line.len()
}

fn byte_to_utf16_offset(line: &str, byte_offset: usize) -> u32 {
    let mut boundary = byte_offset.min(line.len());
    while boundary > 0 && !line.is_char_boundary(boundary) {
        boundary -= 1;
    }
    line[..boundary].encode_utf16().count() as u32
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompletionContext {
    InsideString,
    AfterColon,
    RootLineStart,
    InsideBlockLineStart,
    VariableDeclaration,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteMode {
    None,
    Double,
    Triple,
}

fn position_to_byte_offset(text: &str, position: Position) -> usize {
    let mut line_start = 0usize;
    let mut current_line = 0u32;

    for (idx, ch) in text.char_indices() {
        if current_line >= position.line {
            break;
        }
        if ch == '\n' {
            current_line += 1;
            line_start = idx + 1;
        }
    }

    if current_line < position.line {
        return text.len();
    }

    let line_end = text[line_start..]
        .find('\n')
        .map_or(text.len(), |idx| line_start + idx);
    let raw_line = &text[line_start..line_end];
    let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
    line_start + utf16_to_byte_offset(line, position.character as usize)
}

fn scan_line_ignoring_strings(text: &str, cursor_offset: usize) -> (String, bool) {
    let mut end = cursor_offset.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = &text[..end];

    let mut mode = QuoteMode::None;
    let mut escaped = false;
    let mut current_line = String::new();
    let mut idx = 0usize;

    while idx < prefix.len() {
        let rest = &prefix[idx..];
        match mode {
            QuoteMode::None => {
                if rest.starts_with("\"\"\"") {
                    current_line.push_str("   ");
                    idx += 3;
                    mode = QuoteMode::Triple;
                    continue;
                }
                let ch = rest.chars().next().unwrap();
                if ch == '"' {
                    mode = QuoteMode::Double;
                    escaped = false;
                    current_line.push(' ');
                } else if ch == '\n' {
                    current_line.clear();
                } else {
                    current_line.push(ch);
                }
                idx += ch.len_utf8();
            }
            QuoteMode::Double => {
                let ch = rest.chars().next().unwrap();
                idx += ch.len_utf8();
                if ch == '\n' {
                    current_line.clear();
                    continue;
                }
                if escaped {
                    escaped = false;
                    current_line.push(' ');
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                    current_line.push(' ');
                    continue;
                }
                if ch == '"' {
                    mode = QuoteMode::None;
                    current_line.push(' ');
                    continue;
                }
                current_line.push(' ');
            }
            QuoteMode::Triple => {
                if rest.starts_with("\"\"\"") {
                    current_line.push_str("   ");
                    idx += 3;
                    mode = QuoteMode::None;
                    continue;
                }
                let ch = rest.chars().next().unwrap();
                idx += ch.len_utf8();
                if ch == '\\' {
                    current_line.push(' ');
                    if idx < prefix.len() {
                        let next = prefix[idx..].chars().next().unwrap();
                        idx += next.len_utf8();
                        if next == '\n' {
                            current_line.clear();
                        } else {
                            current_line.push(' ');
                        }
                    }
                    continue;
                }
                if ch == '\n' {
                    current_line.clear();
                } else {
                    current_line.push(' ');
                }
            }
        }
    }

    (current_line, mode != QuoteMode::None)
}

fn is_after_colon_context(sanitized_before: &str) -> bool {
    let Some(colon) = sanitized_before.rfind(':') else {
        return false;
    };
    let before_colon = sanitized_before[..colon].trim();
    if before_colon.is_empty()
        || before_colon.contains('>')
        || before_colon.contains('(')
        || before_colon.contains(')')
    {
        return false;
    }

    let first_word = before_colon.split_whitespace().next().unwrap_or("");
    if matches!(
        first_word,
        "Template" | "Realm" | "Include" | "Const"
    ) {
        return false;
    }

    let after_colon = sanitized_before[colon + 1..].trim();
    after_colon
        .chars()
        .all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '-')
}

fn inside_block_body(cst: &SyntaxNode, text: &str, position: Position, current_line: &str) -> bool {
    let current_indent = current_line
        .chars()
        .take_while(|ch| ch.is_whitespace())
        .count();

    for node in cst.descendants() {
        if node.kind() != YtlKind::Block {
            continue;
        }
        let range = node.text_range();
        let start = offset_to_position(text, range.start());
        let end = offset_to_position(text, range.end());
        let block_indent = text
            .lines()
            .nth(start.line as usize)
            .map(|line| line.chars().take_while(|ch| ch.is_whitespace()).count())
            .unwrap_or(0);

        if position.line > start.line && position.line <= end.line && current_indent > block_indent
        {
            return true;
        }
    }

    false
}

fn detect_completion_context(
    cst: &SyntaxNode,
    text: &str,
    position: Position,
    current_line: &str,
    sanitized_before: &str,
    in_string: bool,
) -> CompletionContext {
    if in_string {
        return CompletionContext::InsideString;
    }

    if is_after_colon_context(sanitized_before) {
        return CompletionContext::AfterColon;
    }

    let indent = sanitized_before
        .chars()
        .take_while(|ch| *ch == ' ' || *ch == '\t')
        .count();
    let trimmed = sanitized_before.trim_start();

    if trimmed.is_empty() {
        if indent > 0 || inside_block_body(cst, text, position, current_line) {
            return CompletionContext::InsideBlockLineStart;
        }
        return CompletionContext::RootLineStart;
    }

    let word = trimmed.trim_end();
    let is_identifier_prefix = !word.is_empty()
        && word
            .chars()
            .all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '-');

    if is_identifier_prefix {
        return CompletionContext::VariableDeclaration;
    }

    CompletionContext::Other
}

fn template_call_completions(
    cst: &SyntaxNode,
    uri: &Uri,
    root_path: Option<&Path>,
    locale: &Locale,
) -> Vec<CompletionItem> {
    let mut items = Vec::new();
    let file_dir = if let Some(path) = uri.to_file_path() {
        path.parent().unwrap_or(Path::new(".")).to_path_buf()
    } else {
        PathBuf::from(".")
    };
    let templates = ytl_core::templates::collect_templates_with_includes(cst, &file_dir, root_path);

    for (name, overloads) in &templates {
        if overloads.is_empty() {
            continue;
        }

        let signatures = overloads
            .iter()
            .map(|info| info.signature())
            .collect::<Vec<_>>()
            .join(" | ");
        let detail_name = if signatures.is_empty() {
            name.clone()
        } else {
            format!("{name}({signatures})")
        };

        items.push(CompletionItem {
            label: name.clone(),
            kind: Some(CompletionItemKind::FUNCTION),
            detail: Some(
                locale
                    .completion_template_detail
                    .replacen("{}", &detail_name, 1),
            ),
            documentation: Some(Documentation::MarkupContent(MarkupContent {
                kind: MarkupKind::Markdown,
                value: locale.completion_template_doc.replacen("{}", name, 1),
            })),
            insert_text: Some(format!("{name}($1)")),
            insert_text_format: Some(InsertTextFormat::SNIPPET),
            command: Some(Command {
                title: "Trigger Parameter Hints".to_string(),
                command: "editor.action.triggerParameterHints".to_string(),
                arguments: None,
            }),
            ..Default::default()
        });
    }

    items
}

fn keyword_completion(label: &str) -> CompletionItem {
    CompletionItem {
        label: label.to_string(),
        kind: Some(CompletionItemKind::KEYWORD),
        ..Default::default()
    }
}

fn cursor_in_line_comment(current_line: &str, cursor_byte: usize) -> bool {
    let cursor_char = current_line[..cursor_byte.min(current_line.len())]
        .chars()
        .count();
    tokenize(current_line).iter().any(|token| {
        token.kind == TokenKind::Comment
            && cursor_char >= token.char
            && cursor_char <= token.char + token.text.chars().count()
    })
}

fn boolean_literal_completions_at(
    current_line: &str,
    char_pos: usize,
    line: u32,
    locale: &Locale,
) -> Option<Vec<CompletionItem>> {
    let cursor_byte = utf16_to_byte_offset(current_line, char_pos);
    if cursor_in_line_comment(current_line, cursor_byte) {
        return None;
    }
    let before = &current_line[..cursor_byte];

    let mut token_start = before.len();
    for (idx, ch) in before.char_indices().rev() {
        if ch.is_ascii_alphabetic() || ch == '@' {
            token_start = idx;
        } else {
            break;
        }
    }
    let typed = &before[token_start..];
    if !typed.starts_with('@') || typed[1..].contains('@') {
        return None;
    }
    let before_token = &before[..token_start];
    if before_token
        .chars()
        .next_back()
        .is_some_and(|ch| !ch.is_whitespace() && !matches!(ch, '[' | '(' | ','))
    {
        return None;
    }
    if before_token.trim_end().ends_with('>') {
        return None;
    }

    let lower = typed.to_ascii_lowercase();
    let mut token_end = cursor_byte;
    for ch in current_line[cursor_byte..].chars() {
        if ch.is_ascii_alphabetic() {
            token_end += ch.len_utf8();
        } else {
            break;
        }
    }

    let mut items = Vec::new();
    for (label, is_boolean) in [
        ("@true", true),
        ("@false", true),
        ("@null", false),
        ("@nil", false),
        ("@none", false),
        ("@NaN", false),
        ("@Inf", false),
    ] {
        if !label.to_ascii_lowercase().starts_with(&lower) {
            continue;
        }
        let detail_template = if is_boolean {
            &locale.completion_boolean_detail
        } else {
            &locale.completion_constant_detail
        };
        items.push(CompletionItem {
            label: label.to_string(),
            kind: Some(CompletionItemKind::CONSTANT),
            detail: Some(detail_template.replacen("{}", label, 1)),
            filter_text: Some(label.to_string()),
            text_edit: Some(CompletionTextEdit::Edit(completion_edit(
                current_line,
                line,
                token_start,
                token_end,
                label.to_string(),
            ))),
            ..Default::default()
        });
    }
    (!items.is_empty()).then_some(items)
}

fn completion_edit(
    current_line: &str,
    line: u32,
    start: usize,
    end: usize,
    text: String,
) -> TextEdit {
    TextEdit {
        range: Range {
            start: Position {
                line,
                character: byte_to_utf16_offset(current_line, start),
            },
            end: Position {
                line,
                character: byte_to_utf16_offset(current_line, end),
            },
        },
        new_text: text,
    }
}

fn trigger_suggest_command(locale: &Locale) -> Command {
    Command {
        title: locale.completion_suggest.clone(),
        command: "editor.action.triggerSuggest".to_string(),
        arguments: None,
    }
}

fn include_base_dir(uri: &Uri, root_path: Option<&Path>) -> Option<PathBuf> {
    uri.to_file_path()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .filter(|path| !path.as_os_str().is_empty())
        .or_else(|| root_path.map(Path::to_path_buf))
}

fn include_prefix_is_safe(relative: &str) -> bool {
    let normalized = relative.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let has_hidden_or_bidi = normalized.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{00A0}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    });

    !has_hidden_or_bidi
        && !lower.starts_with('/')
        && !lower.starts_with("~/")
        && !lower.split('/').any(|seg| seg == "..")
}

fn include_is_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn split_include_segment(normalized: &str, is_drive: bool) -> (&str, &str) {
    if is_drive && normalized.len() == 2 {
        return (normalized, "");
    }
    if is_drive && normalized.len() > 2 && !normalized[2..].contains('/') {
        return (&normalized[..2], &normalized[2..]);
    }
    if normalized.ends_with('/') {
        return (normalized.trim_end_matches('/'), "");
    }
    match normalized.rfind('/') {
        Some(last_slash) => (&normalized[..last_slash], &normalized[last_slash + 1..]),
        None => ("", normalized),
    }
}

fn push_include_path_items(
    items: &mut Vec<CompletionItem>,
    target_dir: &Path,
    dir_part: &str,
    file_prefix_lower: &str,
    listed_targets: &[String],
    leading: &str,
    start: &Position,
    end: &Position,
    current_file: Option<&Path>,
    current_canonical: Option<&Path>,
    locale: &Locale,
) {
    let Ok(read_dir) = fs::read_dir(target_dir) else {
        return;
    };

    let mut entries = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let is_dir = path.is_dir();

        if is_dir {
            let lower_name = name.to_ascii_lowercase();
            if matches!(lower_name.as_str(), ".git" | "target" | "node_modules") {
                continue;
            }
        } else {
            let is_ytl = path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("ytl"));
            if !is_ytl {
                continue;
            }
        }

        let is_current_file = current_file.is_some_and(|current| current == path.as_path())
            || current_canonical.is_some_and(|current| {
                fs::canonicalize(&path).map_or(false, |entry| entry.as_path() == current)
            });
        if is_current_file {
            continue;
        }

        if !file_prefix_lower.is_empty() && !name.to_lowercase().starts_with(file_prefix_lower) {
            continue;
        }

        let full_relative = if dir_part.is_empty() {
            name
        } else {
            format!("{}/{}", dir_part.trim_end_matches('/'), name)
        };

        if !is_dir {
            let normalized_candidate = full_relative.replace('\\', "/").to_lowercase();
            if listed_targets
                .iter()
                .any(|listed| listed == &normalized_candidate)
            {
                continue;
            }
        }

        entries.push((full_relative, is_dir));
    }

    entries.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));

    for (full_relative, is_dir) in entries {
        let mut display = full_relative;
        if is_dir {
            display.push('/');
        }
        let insert_text = format!("{}{}", leading, display);
        let edit = TextEdit {
            range: Range {
                start: start.clone(),
                end: end.clone(),
            },
            new_text: insert_text.clone(),
        };
        items.push(CompletionItem {
            label: display,
            kind: Some(if is_dir {
                CompletionItemKind::FOLDER
            } else {
                CompletionItemKind::FILE
            }),
            insert_text: Some(insert_text),
            text_edit: Some(CompletionTextEdit::Edit(edit)),
            command: if is_dir {
                Some(trigger_suggest_command(locale))
            } else {
                None
            },
            ..Default::default()
        });
    }
}

fn include_path_completions_at(
    current_line: &str,
    char_pos: usize,
    line: u32,
    uri: &Uri,
    root_path: Option<&Path>,
    locale: &Locale,
) -> Option<Vec<CompletionItem>> {
    let cursor_byte = utf16_to_byte_offset(current_line, char_pos);
    let trimmed_start = current_line.len() - current_line.trim_start().len();
    if cursor_byte < trimmed_start {
        return None;
    }
    let content = &current_line[trimmed_start..];
    let cursor_in_line = cursor_byte - trimmed_start;
    let before = &content[..cursor_in_line];
    let Some(rest) = before.strip_prefix("Include") else {
        return None;
    };
    let directive = "Include";
    if rest.chars().next().is_some_and(|c| !c.is_whitespace()) {
        return None;
    }

    let directive_len = directive.len();
    let after_directive = &content[directive_len..cursor_in_line];
    let last_comma = after_directive.rfind(',');
    let separator_end = last_comma
        .map(|idx| directive_len + idx + 1)
        .unwrap_or(directive_len);
    let raw_segment = &content[separator_end..cursor_in_line];
    let leading_ws = raw_segment.len() - raw_segment.trim_start().len();
    let segment_start = separator_end + leading_ws;
    let typed_segment = &content[segment_start..cursor_in_line];
    let needs_leading_space = segment_start == directive_len && typed_segment.is_empty();

    let listed_targets: Vec<String> = content[directive_len..separator_end]
        .split(',')
        .map(|part| part.trim().trim_matches('"'))
        .filter(|part| !part.is_empty())
        .map(|part| {
            part.strip_prefix("ytl://")
                .unwrap_or(part)
                .replace('\\', "/")
                .to_lowercase()
        })
        .collect();

    let relative_typed = typed_segment
        .strip_prefix("ytl://")
        .unwrap_or(typed_segment);

    if !include_prefix_is_safe(relative_typed) {
        return Some(Vec::new());
    }

    let leading = if needs_leading_space { " " } else { "" };
    let start = Position {
        line,
        character: byte_to_utf16_offset(current_line, trimmed_start + segment_start),
    };
    let end = Position {
        line,
        character: byte_to_utf16_offset(current_line, cursor_byte),
    };
    let mut items = Vec::new();

    let normalized = relative_typed.replace('\\', "/");
    let is_drive = include_is_drive_path(&normalized);
    let (dir_part, file_prefix) = split_include_segment(&normalized, is_drive);
    let file_prefix_lower = file_prefix.to_lowercase();

    let current_file = uri.to_file_path().map(|path| path.into_owned());
    let current_canonical = current_file
        .as_ref()
        .and_then(|path| fs::canonicalize(path).ok());

    if is_drive {
        let target_dir = if dir_part.len() == 2 && include_is_drive_path(dir_part) {
            PathBuf::from(format!("{}/", dir_part))
        } else {
            PathBuf::from(dir_part)
        };
        push_include_path_items(
            &mut items,
            &target_dir,
            dir_part,
            &file_prefix_lower,
            &listed_targets,
            leading,
            &start,
            &end,
            current_file.as_deref(),
            current_canonical.as_deref(),
            locale,
        );
    } else if let Some(base) = include_base_dir(uri, root_path) {
        if let Ok(canonical_base) = fs::canonicalize(&base) {
            let target_dir = if dir_part.is_empty() {
                canonical_base.clone()
            } else {
                canonical_base.join(dir_part)
            };
            if let Ok(canonical_target) = fs::canonicalize(&target_dir) {
                if canonical_target.starts_with(&canonical_base) {
                    push_include_path_items(
                        &mut items,
                        &canonical_target,
                        dir_part,
                        &file_prefix_lower,
                        &listed_targets,
                        leading,
                        &start,
                        &end,
                        current_file.as_deref(),
                        current_canonical.as_deref(),
                        locale,
                    );
                }
            }
        }
    }

    if cfg!(windows) && relative_typed.is_empty() {
        for letter in 'A'..='Z' {
            let root = format!("{}:\\", letter);
            if !Path::new(&root).exists() {
                continue;
            }
            let display = format!("{}:/", letter);
            let insert_text = format!("{}{}", leading, display);
            let edit = TextEdit {
                range: Range {
                    start: start.clone(),
                    end: end.clone(),
                },
                new_text: insert_text.clone(),
            };
            items.push(CompletionItem {
                label: display,
                kind: Some(CompletionItemKind::FOLDER),
                insert_text: Some(insert_text),
                text_edit: Some(CompletionTextEdit::Edit(edit)),
                command: Some(trigger_suggest_command(locale)),
                ..Default::default()
            });
        }
    }

    Some(items)
}

pub fn directive_completions_at(
    current_line: &str,
    char_pos: usize,
    line: u32,
    locale: &Locale,
) -> Option<Vec<CompletionItem>> {
    let cursor_byte = utf16_to_byte_offset(current_line, char_pos);
    let before = &current_line[..cursor_byte];
    let trimmed = before.trim_start();

    if !trimmed.starts_with('#') {
        return None;
    }

    let trim_offset = before.len() - trimmed.len();

    // === Step 2: inside #allow<security. ===
    if let Some(angle_idx) = trimmed.find("#allow<") {
        let inside_start = angle_idx + "#allow<".len();
        let inside = &trimmed[inside_start..];
        if inside.contains('>') {
            return None;
        }

        let inside_trimmed = inside.trim_start();
        let inside_offset = trim_offset + inside_start + (inside.len() - inside_trimmed.len());
        let inside_lower = inside_trimmed.to_ascii_lowercase();

        if let Some(type_prefix) = inside_lower.strip_prefix("security.") {
            if type_prefix.chars().any(|c| c.is_whitespace()) {
                return None;
            }

            let type_start = inside_offset + "security.".len();
            let has_closing = current_line[cursor_byte..].trim_start().starts_with('>');
            let mut items = Vec::new();

            if let Some((category, rule_prefix)) = type_prefix.split_once('.') {
                if rule_prefix.contains('.')
                    || !ytl_core::directives::SECURITY_TYPES
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(category))
                {
                    return None;
                }
                let rule_start = type_start + category.len() + 1;
                let mut candidates = vec!["all"];
                candidates.extend_from_slice(ytl_core::directives::security_rules_for(category));
                for rule in candidates {
                    if !rule_prefix.is_empty() && !rule.starts_with(rule_prefix) {
                        continue;
                    }
                    let insert_text = if has_closing {
                        rule.to_string()
                    } else {
                        format!("{rule}>")
                    };
                    let full = format!("{category}.{rule}");
                    items.push(CompletionItem {
                        label: rule.to_string(),
                        kind: Some(CompletionItemKind::KEYWORD),
                        detail: Some(locale.completion_suppress_security_type.replacen(
                            "{}",
                            &format!("security.{full}"),
                            1,
                        )),
                        filter_text: Some(full),
                        text_edit: Some(CompletionTextEdit::Edit(completion_edit(
                            current_line,
                            line,
                            rule_start,
                            cursor_byte,
                            insert_text,
                        ))),
                        ..Default::default()
                    });
                }
                return if items.is_empty() { None } else { Some(items) };
            }

            for type_name in ytl_core::directives::SECURITY_TYPES {
                if !type_prefix.is_empty() && !type_name.starts_with(type_prefix) {
                    continue;
                }
                let insert_text = if has_closing {
                    (*type_name).to_string()
                } else {
                    format!("{}>", type_name)
                };
                items.push(CompletionItem {
                    label: (*type_name).to_string(),
                    kind: Some(CompletionItemKind::KEYWORD),
                    detail: Some(
                        locale
                            .completion_suppress_security_type
                            .replacen("{}", type_name, 1),
                    ),
                    filter_text: Some((*type_name).to_string()),
                    text_edit: Some(CompletionTextEdit::Edit(completion_edit(
                        current_line,
                        line,
                        type_start,
                        cursor_byte,
                        insert_text,
                    ))),
                    ..Default::default()
                });
            }

            return if items.is_empty() { None } else { Some(items) };
        }

        if "security.".starts_with(&inside_lower) {
            return Some(vec![CompletionItem {
                label: "security.<type>".to_string(),
                kind: Some(CompletionItemKind::KEYWORD),
                detail: Some(locale.completion_choose_security.clone()),
                filter_text: Some("security.".to_string()),
                text_edit: Some(CompletionTextEdit::Edit(completion_edit(
                    current_line,
                    line,
                    inside_offset,
                    cursor_byte,
                    "security.".to_string(),
                ))),
                command: Some(trigger_suggest_command(locale)),
                ..Default::default()
            }]);
        }

        return None;
    }

    // === Step 1: typing #allow ===
    let typed = trimmed.trim_start_matches('#').trim_end();
    let typed_lower = typed.to_ascii_lowercase();
    if typed_lower.is_empty() || "allow".starts_with(&typed_lower) {
        return Some(vec![CompletionItem {
            label: "#allow<security.<type>>".to_string(),
            kind: Some(CompletionItemKind::KEYWORD),
            detail: Some(locale.completion_suppress_security.clone()),
            filter_text: Some("#allow<security.".to_string()),
            text_edit: Some(CompletionTextEdit::Edit(completion_edit(
                current_line,
                line,
                trim_offset,
                cursor_byte,
                "#allow<security.".to_string(),
            ))),
            command: Some(trigger_suggest_command(locale)),
            ..Default::default()
        }]);
    }

    None
}

fn field_at_cursor(cst: &SyntaxNode, offset: usize) -> Option<SyntaxNode> {
    let offset = rowan::TextSize::from(offset as u32);
    cst.descendants()
        .filter(|node| node.kind() == YtlKind::Field)
        .filter(|node| {
            let range = node.text_range();
            range.start() <= offset && offset <= range.end()
        })
        .min_by_key(|node| node.text_range().len())
}

fn enclosing_block_at_position(
    cst: &SyntaxNode,
    text: &str,
    position: Position,
    current_line: &str,
) -> Option<SyntaxNode> {
    let current_indent = current_line
        .chars()
        .take_while(|c| c.is_whitespace())
        .count();
    cst.descendants()
        .filter(|node| node.kind() == YtlKind::Block)
        .filter(|node| {
            let range = node.text_range();
            let start = offset_to_position(text, range.start());
            let end = offset_to_position(text, range.end());
            if position.line < start.line || position.line > end.line {
                return false;
            }
            let block_indent = text
                .lines()
                .nth(start.line as usize)
                .map(|line| line.chars().take_while(|c| c.is_whitespace()).count())
                .unwrap_or(0);
            position.line == start.line || current_indent > block_indent
        })
        .min_by_key(|node| node.text_range().len())
}

fn direct_array_declaration(scope: &SyntaxNode, base: &str) -> Option<SyntaxNode> {
    scope.children().find(|child| {
        matches!(child.kind(), YtlKind::Field | YtlKind::ConstKeyword)
            && append::field_name(child).as_deref() == Some(base)
            && append::declaration_is_array(child)
    })
}

fn find_inherited_array_declaration(
    block: &SyntaxNode,
    base: &str,
    all_blocks: &std::collections::HashMap<String, SyntaxNode>,
    stack: &mut Vec<usize>,
) -> Option<SyntaxNode> {
    let key = usize::from(block.text_range().start());
    if stack.contains(&key) {
        return None;
    }
    stack.push(key);
    if let Some(declaration) = direct_array_declaration(block, base) {
        stack.pop();
        return Some(declaration);
    }
    let parents = block
        .children()
        .find(|child| child.kind() == YtlKind::BlockParents)
        .map(|parents| get_parents(&parents))
        .unwrap_or_default();
    let result = parents.into_iter().rev().find_map(|parent_name| {
        all_blocks
            .get(&parent_name)
            .and_then(|parent| find_inherited_array_declaration(parent, base, all_blocks, stack))
    });
    stack.pop();
    result
}

fn array_declaration_for_completion(
    cst: &SyntaxNode,
    text: &str,
    uri: &Uri,
    root_path: Option<&Path>,
    scope: &SyntaxNode,
    base: &str,
) -> Option<SyntaxNode> {
    if let Some(declaration) = direct_array_declaration(scope, base) {
        return Some(declaration);
    }
    let block = if scope.kind() == YtlKind::Realm {
        scope.parent().filter(|parent| parent.kind() == YtlKind::Block)?
    } else if scope.kind() == YtlKind::Block {
        scope.clone()
    } else {
        return None;
    };
    let all_blocks = collect_all_blocks(cst, text, uri, root_path);
    find_inherited_array_declaration(&block, base, &all_blocks, &mut Vec::new())
}

fn removal_value_completions(
    cst: &SyntaxNode,
    position: Position,
    text: &str,
    current_line: &str,
    cursor_byte: usize,
    uri: &Uri,
    root_path: Option<&Path>,
) -> Option<Vec<CompletionItem>> {
    let cursor_offset = position_to_byte_offset(text, position);
    let line_start = cursor_offset.saturating_sub(cursor_byte);
    let mut base_name: Option<String> = None;
    let mut open_bracket: Option<usize> = None;
    let field_node = field_at_cursor(cst, cursor_offset);

    let trimmed = current_line.trim_start();
    let indent = current_line.len() - trimmed.len();
    if let Some(after_dash) = trimmed.strip_prefix('-') {
        let name_end = after_dash
            .find(|c: char| c.is_whitespace() || c == '[')
            .unwrap_or(after_dash.len());
        let base = after_dash[..name_end].trim();
        if !base.is_empty()
            && let Some(bracket_rel) = trimmed.find('[')
        {
            let bracket = line_start + indent + bracket_rel;
            if cursor_offset > bracket && !text[bracket + 1..cursor_offset].contains(']') {
                base_name = Some(base.to_string());
                open_bracket = Some(bracket);
            }
        }
    }

    if base_name.is_none()
        && let Some(field) = field_node.as_ref()
        && let Some(base) = append::remove_base_name(field)
        && let Some(name_token) = field
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .find(|token| token.kind() == YtlKind::FieldName)
    {
        let search_start = usize::from(name_token.text_range().end());
        if cursor_offset >= search_start {
            let between = &text[search_start..cursor_offset];
            if let Some(last_open) = between.rfind('[') {
                let after_open = &between[last_open + 1..];
                if !after_open.contains(']') {
                    base_name = Some(base);
                    open_bracket = Some(search_start + last_open);
                }
            }
        }
    }

    let base = base_name?;
    let open_bracket = open_bracket?;

    let scope = field_node
        .as_ref()
        .and_then(|field| field.parent())
        .or_else(|| enclosing_block_at_position(cst, text, position, current_line))
        .unwrap_or_else(|| cst.clone());

    let Some(declaration) =
        array_declaration_for_completion(cst, text, uri, root_path, &scope, &base)
    else {
        return Some(Vec::new());
    };
    let elements = append::mutation_element_texts(&declaration);
    if elements.is_empty() {
        return Some(Vec::new());
    }

    let before_content = &text[open_bracket + 1..cursor_offset];
    let segment_start = before_content
        .rfind([',', '\n', '\r'])
        .map(|index| index + 1)
        .unwrap_or(0);

    let mut excluded: Vec<String> = append::split_array_values(&before_content[..segment_start])
        .into_iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect();
    let cursor_size = rowan::TextSize::from(cursor_offset as u32);
    for child in scope.children() {
        if child.kind() != YtlKind::Field
            || append::remove_base_name(&child).as_deref() != Some(base.as_str())
            || child.text_range().end() > cursor_size
            || field_node
                .as_ref()
                .is_some_and(|field| field.text_range() == child.text_range())
        {
            continue;
        }
        excluded.extend(append::mutation_element_texts(&child));
    }

    let raw_segment = &before_content[segment_start..];
    let leading = raw_segment.len() - raw_segment.trim_start().len();
    let element_start = open_bracket + 1 + segment_start + leading;
    let prefix = text[element_start..cursor_offset].trim();
    let edit_range = Range {
        start: offset_to_position(text, rowan::TextSize::from(element_start as u32)),
        end: position,
    };

    let mut items = Vec::new();
    for element in elements {
        if excluded
            .iter()
            .any(|already| append::removal_element_eq(&element, already))
        {
            continue;
        }
        if !prefix.is_empty() && !element.starts_with(prefix) {
            continue;
        }
        if items
            .iter()
            .any(|item: &CompletionItem| item.label == element)
        {
            continue;
        }
        items.push(CompletionItem {
            label: element.clone(),
            kind: Some(CompletionItemKind::VALUE),
            filter_text: Some(element.clone()),
            text_edit: Some(CompletionTextEdit::Edit(TextEdit {
                range: edit_range.clone(),
                new_text: element,
            })),
            ..Default::default()
        });
    }

    Some(items)
}

pub fn get_completions(
    cst: &SyntaxNode,
    position: Position,
    text: &str,
    uri: &Uri,
    root_path: Option<&Path>,
    locale: &Locale,
) -> Vec<CompletionItem> {
    let mut items = Vec::new();

    let current_line = text.lines().nth(position.line as usize).unwrap_or("");
    let cursor_byte = utf16_to_byte_offset(current_line, position.character as usize);
    let trimmed_line = current_line.trim();

    let cursor_offset = position_to_byte_offset(text, position);
    let (sanitized_before, in_string) = scan_line_ignoring_strings(text, cursor_offset);
    let context = detect_completion_context(
        cst,
        text,
        position,
        current_line,
        &sanitized_before,
        in_string,
    );

    if context == CompletionContext::InsideString {
        return Vec::new();
    }

    if inside_template_params(text, cursor_offset) {
        return template_type_completions_at(current_line, position.character as usize, locale)
            .unwrap_or_default();
    }

    if let Some(items) = directive_completions_at(
        current_line,
        position.character as usize,
        position.line,
        locale,
    ) {
        return items;
    }

    if let Some(items) = include_path_completions_at(
        current_line,
        position.character as usize,
        position.line,
        uri,
        root_path,
        locale,
    ) {
        return items;
    }

    if current_line.contains('*') {
        let index = ReferenceIndex::build(cst, text, uri, root_path, locale);
        let items = index.reference_completions(cst, text, position);
        if !items.is_empty() {
            return items;
        }
    }

    // Include path completion fallback
    if trimmed_line.starts_with("Include") {
        let indent_len = current_line.len() - current_line.trim_start().len();
        let directive_len = "Include".len();
        let after_directive = indent_len + directive_len;
        if cursor_byte > after_directive {
            let path_region = &current_line[after_directive..cursor_byte];
            let path_start = after_directive + (path_region.len() - path_region.trim_start().len());
            let end_idx = cursor_byte;
            if path_start <= end_idx {
                let path_prefix = &current_line[path_start..end_idx];
                let without_scheme = path_prefix.strip_prefix("ytl://").unwrap_or(path_prefix);
                let clean_prefix = without_scheme.replace("//", "/").replace("\\", "/");

                let file_dir = if let Some(path) = uri.to_file_path() {
                    path.parent().unwrap_or(Path::new(".")).to_path_buf()
                } else {
                    PathBuf::from(".")
                };

                let (dir_part, file_prefix) = if let Some(last_slash) = clean_prefix.rfind('/') {
                    (&clean_prefix[..last_slash], &clean_prefix[last_slash + 1..])
                } else {
                    ("", clean_prefix.as_str())
                };

                // 1. Р•СЃР»Рё РїРѕР»СЊР·РѕРІР°С‚РµР»СЊ РЅРёС‡РµРіРѕ РЅРµ РІРІРµР» РїРѕСЃР»Рµ ytl://, РїСЂРµРґР»Р°РіР°РµРј РґРёСЃРєРё (РЅР° Windows)
                if dir_part.is_empty() && file_prefix.is_empty() {
                    if cfg!(windows) {
                        for drive in &["C:/", "D:/", "E:/", "F:/"] {
                            let start_pos = Position {
                                line: position.line,
                                character: byte_to_utf16_offset(current_line, path_start),
                            };
                            let end_pos = Position {
                                line: position.line,
                                character: byte_to_utf16_offset(current_line, end_idx),
                            };
                            let edit = TextEdit {
                                range: Range {
                                    start: start_pos,
                                    end: end_pos,
                                },
                                new_text: drive.to_string(),
                            };
                            items.push(CompletionItem {
                                label: drive.to_string(),
                                kind: Some(CompletionItemKind::FOLDER),
                                text_edit: Some(CompletionTextEdit::Edit(edit)),
                                command: Some(trigger_suggest_command(locale)),
                                ..Default::default()
                            });
                        }
                    }
                }

                // 2. РћРїСЂРµРґРµР»СЏРµРј С†РµР»РµРІСѓСЋ РґРёСЂРµРєС‚РѕСЂРёСЋ
                let target_dir = resolve_path(dir_part, &file_dir, root_path);

                if let Ok(entries) = fs::read_dir(&target_dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        let name = entry.file_name().to_string_lossy().to_string();

                        if !name.to_lowercase().starts_with(&file_prefix.to_lowercase()) {
                            continue;
                        }

                        let full_path = if dir_part.is_empty() {
                            name.clone()
                        } else {
                            format!("{}/{}", dir_part.trim_end_matches('/'), name)
                        };

                        let start_pos = Position {
                            line: position.line,
                            character: byte_to_utf16_offset(current_line, path_start),
                        };
                        let end_pos = Position {
                            line: position.line,
                            character: byte_to_utf16_offset(current_line, end_idx),
                        };

                        let new_text = if path.is_dir() {
                            format!("{}/", full_path)
                        } else {
                            full_path.clone()
                        };

                        let edit = TextEdit {
                            range: Range {
                                start: start_pos,
                                end: end_pos,
                            },
                            new_text,
                        };

                        let trigger_command = Some(trigger_suggest_command(locale));

                        if path.is_dir() {
                            items.push(CompletionItem {
                                label: format!("{}/", full_path),
                                kind: Some(CompletionItemKind::FOLDER),
                                text_edit: Some(CompletionTextEdit::Edit(edit)),
                                command: trigger_command.clone(),
                                ..Default::default()
                            });
                        } else if path.extension().map_or(false, |ext| ext == "ytl") {
                            items.push(CompletionItem {
                                label: full_path,
                                kind: Some(CompletionItemKind::FILE),
                                text_edit: Some(CompletionTextEdit::Edit(edit)),
                                ..Default::default()
                            });
                        }
                    }
                }
            }
        }
        return items;
    }

    if let Some(items) = removal_value_completions(
        cst,
        position,
        text,
        current_line,
        cursor_byte,
        uri,
        root_path,
    ) {
        return items;
    }

    if let Some(items) =
        field_type_completions_at(current_line, position.character as usize, locale)
    {
        return items;
    }

    // 1. РџСЂРѕРІРµСЂРєР° РЅР° { ... }
    let open_brace = current_line.find('{');
    let close_brace = current_line.rfind('}');

    let mut in_parents = false;
    if let Some(open_idx) = open_brace {
        if cursor_byte > open_idx && close_brace.map_or(true, |close_idx| cursor_byte <= close_idx)
        {
            in_parents = true;
        }
    }

    if in_parents {
        let mut current_block_name = String::new();
        for node in cst.descendants() {
            if node.kind() == YtlKind::Block {
                let start = offset_to_position(text, node.text_range().start());
                if start.line == position.line {
                    if let Some(name_token) = node
                        .children_with_tokens()
                        .filter_map(|el| el.into_token())
                        .find(|t| t.kind() == YtlKind::BlockName)
                    {
                        current_block_name = name_token.text().trim().to_string();
                        break;
                    }
                }
            }
        }

        let mut existing_parents = Vec::new();
        if let (Some(open), Some(close)) = (open_brace, close_brace) {
            if open + 1 < close {
                let inside = &current_line[open + 1..close];
                for part in inside.split(',') {
                    let name = part.trim();
                    if !name.is_empty() {
                        existing_parents.push(name.to_string());
                    }
                }
            }
        }

        let all_blocks = collect_all_blocks(cst, text, uri, root_path);

        for (name, _) in &all_blocks {
            if !name.is_empty() && name != &current_block_name && !existing_parents.contains(name) {
                items.push(CompletionItem {
                    label: name.clone(),
                    kind: Some(CompletionItemKind::CLASS),
                    detail: Some(locale.completion_block.clone()),
                    ..Default::default()
                });
            }
        }
        return items;
    }

    if let Some(items) = boolean_literal_completions_at(
        current_line,
        position.character as usize,
        position.line,
        locale,
    ) {
        return items;
    }

    if context == CompletionContext::AfterColon {
        return template_call_completions(cst, uri, root_path, locale);
    }

    let mut current_block = None;
    for node in cst.descendants() {
        if node.kind() == YtlKind::Block {
            let range = node.text_range();
            let start = offset_to_position(text, range.start());
            let end = offset_to_position(text, range.end());

            let block_indent = text
                .lines()
                .nth(start.line as usize)
                .map(|l| l.chars().take_while(|c| c.is_whitespace()).count())
                .unwrap_or(0);
            let current_indent = current_line
                .chars()
                .take_while(|c| c.is_whitespace())
                .count();

            if position.line >= start.line && position.line <= end.line {
                if position.line == start.line || current_indent > block_indent {
                    current_block = Some(node);
                    break;
                }
            }
        }
    }

    if let Some(block) = current_block {
        let mut existing_fields: Vec<String> = Vec::new();
        for child in block.children() {
            if child.kind() == YtlKind::Field {
                if let Some(name) = child
                    .children_with_tokens()
                    .filter_map(|el| el.into_token())
                    .find(|t| t.kind() == YtlKind::FieldName)
                    .map(|t| t.text().trim().to_string())
                {
                    existing_fields.push(name);
                }
            }
        }

        let mut field_names = Vec::new();

        // 1. РџРћР›РЇ РћРў Р РћР”РРўР•Р›Р•Р™
        if let Some(parents_node) = block.children().find(|n| n.kind() == YtlKind::BlockParents) {
            let parent_names = ytl_core::symbols::get_parents(&parents_node);
            let all_blocks = collect_all_blocks(cst, text, uri, root_path);

            for parent_name in parent_names {
                if let Some(parent_block) = all_blocks.get(&parent_name) {
                    let fields = get_fields_from_block(parent_block);
                    for (name, _) in fields {
                        if !existing_fields.contains(&name) && !field_names.contains(&name) {
                            field_names.push(name);
                        }
                    }
                }
            }
        }

        for name in field_names {
            items.push(CompletionItem {
                label: name,
                kind: Some(CompletionItemKind::FIELD),
                ..Default::default()
            });
        }
    }

    // 3. РљР»СЋС‡РµРІС‹Рµ СЃР»РѕРІР°
    match context {
        CompletionContext::RootLineStart => {
            items.push(keyword_completion("Include"));
            items.push(keyword_completion("Template"));
            items.push(keyword_completion("Const"));
        }
        CompletionContext::InsideBlockLineStart => {
            items.push(keyword_completion("Realm"));
            items.push(keyword_completion("Const"));
        }
        CompletionContext::VariableDeclaration => {
            let indent = sanitized_before
                .chars()
                .take_while(|ch| *ch == ' ' || *ch == '\t')
                .count();
            let inside = indent > 0 || inside_block_body(cst, text, position, current_line);
            if inside {
                items.push(keyword_completion("Realm"));
            } else {
                items.push(keyword_completion("Include"));
                items.push(keyword_completion("Template"));
            }
            items.push(keyword_completion("Const"));
        }
        _ => {}
    }

    items
}
#[cfg(test)]
mod tests {
    use super::*;
    use ytl_core::cst_parser::parse_to_cst;
    use ytl_core::lexer::tokenize;
    use ytl_core::locales::load_locale;

    fn labels(items: &[CompletionItem]) -> Vec<String> {
        items.iter().map(|item| item.label.clone()).collect()
    }

    fn complete_include(text: &str, uri: &Uri) -> Vec<CompletionItem> {
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        let character = text.encode_utf16().count() as u32;
        get_completions(
            &cst,
            Position { line: 0, character },
            text,
            uri,
            None,
            &load_locale("en"),
        )
    }

    #[test]
    fn after_arrow_returns_every_template_type_with_docs() {
        let line = "Template t(p > ";
        let items = type_completions_at(line, line.encode_utf16().count(), &load_locale("en"))
            .expect("template types after >");
        let labels = labels(&items);

        for expected in [
            "string", "int", "float", "bool", "range", "percentage", "vec2", "vec3", "ipv4",
            "ipv6", "cidr", "mac", "uuid", "port", "email", "url", "regex",
        ] {
            assert!(
                labels.iter().any(|label| label == expected),
                "missing {expected:?} in {labels:?}"
            );
        }

        assert!(
            items
                .iter()
                .all(|item| item.detail.is_some() && item.documentation.is_some()),
            "every completion must carry a description and an example"
        );
    }

    #[test]
    fn partial_type_filters_completions() {
        let items = type_completions_at("c > ip", 6, &load_locale("en")).expect("types after > ip");
        assert_eq!(
            labels(&items),
            vec!["ipv4", "ipv4.port", "ipv6", "ipv6.port"]
        );
    }

    #[test]
    fn type_completion_after_arrow_includes_composite_and_port_types() {
        let items = type_completions_at("ip > ", 5, &load_locale("en")).expect("types after >");
        let labels = labels(&items);
        for expected in ["ipv4.port", "ipv6.port", "cidr.port", "port"] {
            assert!(
                labels.iter().any(|label| label == expected),
                "missing {expected:?} in {labels:?}"
            );
        }
    }

    #[test]
    fn value_position_does_not_offer_types() {
        assert!(type_completions_at("c > ipv4 1.1.1.1", 16, &load_locale("en")).is_none());
        assert!(type_completions_at("c > ipv4 ", 9, &load_locale("en")).is_none());
    }

    #[test]
    fn cyrillic_and_astral_text_uses_utf16_offsets() {
        let cyrillic = "поле > ";
        let items = type_completions_at(
            cyrillic,
            cyrillic.encode_utf16().count(),
            &load_locale("en"),
        )
        .expect("types after > in a Cyrillic line");
        assert!(labels(&items).iter().any(|label| label == "ipv4"));

        let astral = "🙂 > ip";
        let items = type_completions_at(astral, astral.encode_utf16().count(), &load_locale("en"))
            .expect("types after a partial type in an astral line");
        assert_eq!(
            labels(&items),
            vec!["ipv4", "ipv4.port", "ipv6", "ipv6.port"]
        );
    }

    #[test]
    fn cyrillic_reference_tail_does_not_panic() {
        let text = "port *GameNode_1ю";
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        let uri: Uri = "file:///tmp/cyrillic.ytl"
            .parse()
            .expect("static URI must be valid");
        let character = text.encode_utf16().count() as u32;

        let items = get_completions(
            &cst,
            Position { line: 0, character },
            text,
            &uri,
            None,
            &load_locale("en"),
        );
        let _ = items;
    }

    #[test]
    fn include_path_completion_lists_directories_and_ytl_files_only() {
        let base =
            std::env::temp_dir().join(format!("ytl include completion {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("configs")).expect("create temp dirs");
        for name in [
            "base.ytl",
            "UPPER.YTL",
            "payload.sh",
            "notes.txt",
            "main.ytl",
        ] {
            std::fs::write(base.join(name), "Block:\n    a 1\n").expect("write temp file");
        }
        let main_path = base.join("main.ytl");
        let uri = Uri::from_file_path(&main_path).expect("temp file URI");

        let items = complete_include("Include ", &uri);
        let got = labels(&items);

        for expected in ["configs/", "base.ytl", "UPPER.YTL"] {
            assert!(
                got.iter().any(|label| label == expected),
                "missing {expected:?} in {got:?}"
            );
        }
        for hidden in ["main.ytl", "payload.sh", "notes.txt"] {
            assert!(
                got.iter().all(|label| label != hidden),
                "unexpected {hidden:?} in {got:?}"
            );
        }

        let configs = items
            .iter()
            .find(|item| item.label == "configs/")
            .expect("configs completion");
        assert_eq!(configs.kind, Some(CompletionItemKind::FOLDER));
        assert_eq!(configs.insert_text.as_deref(), Some("configs/"));
        assert_eq!(
            configs
                .command
                .as_ref()
                .map(|command| command.command.as_str()),
            Some("editor.action.triggerSuggest")
        );

        let items = complete_include("Include ../", &uri);
        let _ = std::fs::remove_dir_all(&base);

        assert!(
            items.is_empty(),
            "parent-directory traversal must not produce completions, got {:?}",
            labels(&items)
        );
    }

    #[test]
    fn include_path_completion_supports_comma_lists_and_ytl_scheme() {
        let base = std::env::temp_dir().join(format!("ytl include list {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("configs")).expect("create temp dirs");
        for name in ["ip.ytl", "ipv4.ytl", "base.ytl", "payload.sh", "main.ytl"] {
            std::fs::write(base.join(name), "Block:\n    a 1\n").expect("write temp file");
        }
        let main_path = base.join("main.ytl");
        let uri = Uri::from_file_path(&main_path).expect("temp file URI");

        let items = complete_include("Include ip.ytl, ", &uri);
        let got = labels(&items);
        assert!(
            got.iter().any(|label| label == "ipv4.ytl"),
            "second segment must suggest ipv4.ytl, got {got:?}"
        );
        assert!(
            got.iter().all(|label| label != "ip.ytl"),
            "already listed ip.ytl must be excluded, got {got:?}"
        );
        let ipv4 = items
            .iter()
            .find(|item| item.label == "ipv4.ytl")
            .expect("ipv4 completion");
        assert_eq!(ipv4.insert_text.as_deref(), Some("ipv4.ytl"));
        assert_eq!(ipv4.kind, Some(CompletionItemKind::FILE));

        let items = complete_include("Include ytl://", &uri);
        let got = labels(&items);
        assert!(
            got.iter().any(|label| label == "configs/"),
            "folder must be suggested without ytl://, got {got:?}"
        );
        assert!(
            got.iter().any(|label| label == "base.ytl"),
            "file must be suggested without ytl://, got {got:?}"
        );
        for item in &items {
            assert!(
                !item.label.contains("ytl://"),
                "completion label must not add ytl://: {item:?}"
            );
            if let Some(insert_text) = &item.insert_text {
                assert!(
                    !insert_text.contains("ytl://"),
                    "completion insert_text must not add ytl://: {insert_text:?}"
                );
            }
        }
        let configs = items
            .iter()
            .find(|item| item.label == "configs/")
            .expect("folder completion");
        assert_eq!(configs.kind, Some(CompletionItemKind::FOLDER));
        assert_eq!(configs.insert_text.as_deref(), Some("configs/"));
        assert_eq!(
            configs
                .command
                .as_ref()
                .map(|command| command.command.as_str()),
            Some("editor.action.triggerSuggest")
        );

        let items = complete_include("Include ip.ytl, ytl://", &uri);
        let got = labels(&items);
        assert!(
            got.iter().any(|label| label == "ipv4.ytl"),
            "second segment must suggest ipv4.ytl without ytl://, got {got:?}"
        );
        assert!(
            got.iter()
                .all(|label| label != "ip.ytl" && label != "ytl://ip.ytl"),
            "already listed ip.ytl must stay excluded, got {got:?}"
        );
        for item in &items {
            assert!(
                !item.label.contains("ytl://"),
                "completion label must not add ytl://: {item:?}"
            );
            if let Some(insert_text) = &item.insert_text {
                assert!(
                    !insert_text.contains("ytl://"),
                    "completion insert_text must not add ytl://: {insert_text:?}"
                );
            }
        }
        let ipv4 = items
            .iter()
            .find(|item| item.label == "ipv4.ytl")
            .expect("file completion");
        assert_eq!(ipv4.insert_text.as_deref(), Some("ipv4.ytl"));

        let items = complete_include("Include ytl:", &uri);
        assert!(
            labels(&items).iter().all(|label| !label.contains("ytl://")),
            "ytl:// must not be suggested, got {:?}",
            labels(&items)
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn include_path_completion_supports_nested_folders() {
        let base = std::env::temp_dir().join(format!("ytl include nested {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("a").join("b")).expect("create temp dirs");
        std::fs::write(
            base.join("a").join("b").join("deep.ytl"),
            "Block:\n    a 1\n",
        )
        .expect("write nested file");
        let main_path = base.join("main.ytl");
        std::fs::write(&main_path, "Block:\n    a 1\n").expect("write main file");
        let uri = Uri::from_file_path(&main_path).expect("temp file URI");

        let items = complete_include("Include a/b/", &uri);
        let _ = std::fs::remove_dir_all(&base);

        let deep = items
            .iter()
            .find(|item| item.label == "a/b/deep.ytl")
            .unwrap_or_else(|| panic!("missing nested completion, got {:?}", labels(&items)));
        assert_eq!(deep.kind, Some(CompletionItemKind::FILE));
        assert_eq!(deep.insert_text.as_deref(), Some("a/b/deep.ytl"));
    }

    #[test]
    fn include_path_completion_supports_windows_drive_paths() {
        if !cfg!(windows) {
            return;
        }
        let base = std::env::temp_dir().join(format!("ytl include drive {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let drive_part = base.join("drive_part");
        std::fs::create_dir_all(&drive_part).expect("create temp dirs");
        std::fs::write(drive_part.join("drive.ytl"), "Block:\n    a 1\n")
            .expect("write drive file");
        std::fs::write(drive_part.join("ignore.json"), "{}").expect("write ignored file");
        let main_path = base.join("main.ytl");
        std::fs::write(&main_path, "Block:\n    a 1\n").expect("write main file");
        let uri = Uri::from_file_path(&main_path).expect("temp file URI");

        let drive_path = drive_part.to_string_lossy().replace('\\', "/");
        let items = complete_include(&format!("Include {drive_path}/"), &uri);

        let backslash_path = drive_part.to_string_lossy().to_string();
        let items_backslash = complete_include(&format!("Include {backslash_path}\\"), &uri);
        let items_scheme = complete_include(&format!("Include ytl://{drive_path}/"), &uri);
        let _ = std::fs::remove_dir_all(&base);

        let got = labels(&items);
        assert!(
            got.iter()
                .any(|label| label == &format!("{drive_path}/drive.ytl")),
            "drive path must list drive.ytl, got {got:?}"
        );
        assert!(
            got.iter().all(|label| !label.ends_with("ignore.json")),
            "non-ytl file must be hidden, got {got:?}"
        );

        let got_backslash = labels(&items_backslash);
        assert!(
            got_backslash
                .iter()
                .any(|label| label == &format!("{drive_path}/drive.ytl")),
            "backslash drive path must list drive.ytl, got {got_backslash:?}"
        );

        let got_scheme = labels(&items_scheme);
        let expected_scheme = format!("{drive_path}/drive.ytl");
        assert!(
            got_scheme.iter().any(|label| label == &expected_scheme),
            "scheme drive path must suggest path without ytl://, got {got_scheme:?}"
        );
        assert!(
            got_scheme.iter().all(|label| !label.contains("ytl://")),
            "scheme must not leak into completions, got {got_scheme:?}"
        );
        let scheme_item = items_scheme
            .iter()
            .find(|item| item.label == expected_scheme)
            .expect("scheme drive completion");
        assert_eq!(
            scheme_item.insert_text.as_deref(),
            Some(expected_scheme.as_str())
        );
        assert!(!expected_scheme.contains("ytl://ytl://"));
    }

    #[test]
    fn include_path_completion_rejects_payload_sh_in_list() {
        let base = std::env::temp_dir().join(format!("ytl include payload {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create temp dir");
        for name in ["ip.ytl", "payload.sh", "main.ytl"] {
            std::fs::write(base.join(name), "Block:\n    a 1\n").expect("write temp file");
        }
        let main_path = base.join("main.ytl");
        let uri = Uri::from_file_path(&main_path).expect("temp file URI");

        let items = complete_include("Include ip.ytl, payload", &uri);
        let _ = std::fs::remove_dir_all(&base);

        assert!(
            labels(&items)
                .iter()
                .all(|label| !label.contains("payload.sh")),
            "payload.sh must not be suggested in Include list, got {:?}",
            labels(&items)
        );
    }

    #[test]
    fn completion_after_arrow_inside_template_parameters_uses_type_list() {
        let text = "Template WebNode(ip > ";
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        let uri: Uri = "file:///tmp/typed_arrays.ytl"
            .parse()
            .expect("static URI must be valid");
        let character = text.encode_utf16().count() as u32;
        let items = get_completions(
            &cst,
            Position { line: 0, character },
            text,
            &uri,
            None,
            &load_locale("en"),
        );

        assert!(
            labels(&items).iter().any(|label| label == "ipv4"),
            "get_completions must expose template types after >, got {:?}",
            labels(&items)
        );
        assert!(
            labels(&items).iter().any(|label| label == "vec2"),
            "vec2 must be offered explicitly, got {:?}",
            labels(&items)
        );
        assert!(
            !labels(&items).iter().any(|label| label == "var"),
            "removed var must not be offered, got {:?}",
            labels(&items)
        );
    }

    #[test]
    fn template_param_type_position_offers_only_builtin_types() {
        let line_with_cursor = "Template ServerConfig(ip > |):";
        let cursor = line_with_cursor.find('|').expect("cursor marker");
        let character = line_with_cursor[..cursor].encode_utf16().count() as u32;
        let text = line_with_cursor.replace('|', "");
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(&text)));
        let uri: Uri = "file:///tmp/template_param_type.ytl"
            .parse()
            .expect("static URI must be valid");

        let items = get_completions(
            &cst,
            Position { line: 0, character },
            &text,
            &uri,
            None,
            &load_locale("en"),
        );

        let expected: Vec<String> = TEMPLATE_TYPES
            .iter()
            .map(|(name, _)| (*name).to_string())
            .collect();
        assert_eq!(
            labels(&items),
            expected,
            "only builtin template types are offered after >"
        );
        for expected_type in ["ipv4.port", "ipv6.port", "cidr.port", "port"] {
            assert!(
                labels(&items).iter().any(|label| label == expected_type),
                "expected completion type {expected_type:?} after >"
            );
        }
    }

    #[test]
    fn template_param_name_position_returns_no_completions() {
        let line_with_cursor = "Template ServerConfig(ip > ipv4, |):";
        let cursor = line_with_cursor.find('|').expect("cursor marker");
        let character = line_with_cursor[..cursor].encode_utf16().count() as u32;
        let text = line_with_cursor.replace('|', "");
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(&text)));
        let uri: Uri = "file:///tmp/template_param_name.ytl"
            .parse()
            .expect("static URI must be valid");

        let items = get_completions(
            &cst,
            Position { line: 0, character },
            &text,
            &uri,
            None,
            &load_locale("en"),
        );

        assert!(
            items.is_empty(),
            "new template parameter names must not be completed, got {:?}",
            labels(&items)
        );
    }

    #[test]
    fn ordinary_field_after_arrow_offers_only_complex_types() {
        let text = "c > ";
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        let uri: Uri = "file:///tmp/typed_arrays.ytl"
            .parse()
            .expect("static URI must be valid");
        let items = get_completions(
            &cst,
            Position {
                line: 0,
                character: 4,
            },
            text,
            &uri,
            None,
            &load_locale("en"),
        );
        let labels = labels(&items);

        for expected in [
            "ipv4",
            "ipv4.port",
            "ipv6",
            "ipv6.port",
            "cidr",
            "cidr.port",
            "mac",
            "uuid",
            "port",
            "email",
            "url",
            "regex",
        ] {
            assert!(
                labels.iter().any(|label| label == expected),
                "missing complex type {expected:?} in {labels:?}"
            );
        }
        for excluded in [
            "string",
            "int",
            "float",
            "bool",
            "range",
            "percentage",
            "vec2",
            "vec3",
            "var",
        ] {
            assert!(
                !labels.iter().any(|label| label == excluded),
                "ordinary fields must not offer simple type {excluded:?}, got {labels:?}"
            );
        }
        assert!(
            items
                .iter()
                .all(|item| item.detail.is_some() && item.documentation.is_some()),
            "every completion must carry a description and an example"
        );
    }

    #[test]
    fn template_param_arrow_offers_simple_and_complex_types() {
        let line_with_cursor = "Template t(p > |)";
        let cursor = line_with_cursor.find('|').expect("cursor marker");
        let character = line_with_cursor[..cursor].encode_utf16().count() as u32;
        let text = line_with_cursor.replace('|', "");
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(&text)));
        let uri: Uri = "file:///tmp/template_param_simple.ytl"
            .parse()
            .expect("static URI must be valid");
        let items = get_completions(
            &cst,
            Position { line: 0, character },
            &text,
            &uri,
            None,
            &load_locale("en"),
        );
        let labels = labels(&items);

        for expected in [
            "string",
            "int",
            "float",
            "bool",
            "percentage",
            "vec2",
            "vec3",
            "email",
            "ipv4",
            "range",
        ] {
            assert!(
                labels.iter().any(|label| label == expected),
                "missing template type {expected:?} in {labels:?}"
            );
        }
        for removed in ["var"] {
            assert!(
                !labels.iter().any(|label| label == removed),
                "removed template type {removed:?} must not be offered in {labels:?}"
            );
        }
    }

    #[test]
    fn templates_are_offered_with_empty_call_snippet() {
        let text = "Template Sword(name > string, dmg > int):\n    name name\n\nIron: ";
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        let uri: Uri = "file:///tmp/template_completion.ytl"
            .parse()
            .expect("static URI must be valid");

        let items = get_completions(
            &cst,
            Position {
                line: 3,
                character: 6,
            },
            text,
            &uri,
            None,
            &load_locale("en"),
        );

        let item = items
            .iter()
            .find(|item| item.label == "Sword")
            .expect("template completion");
        assert_eq!(item.kind, Some(CompletionItemKind::FUNCTION));
        assert_eq!(item.insert_text.as_deref(), Some("Sword($1)"));
        assert_eq!(item.insert_text_format, Some(InsertTextFormat::SNIPPET));
        let command = item.command.as_ref().expect("signature help command");
        assert_eq!(command.command, "editor.action.triggerParameterHints");
        assert_eq!(command.title, "Trigger Parameter Hints");
        assert!(command.arguments.is_none());
    }

    #[test]
    fn allow_directive_first_step_offers_angle_syntax() {
        let line = "#allow";
        let items =
            directive_completions_at(line, line.len(), 0, &load_locale("en")).expect("first step");
        assert_eq!(labels(&items), vec!["#allow<security.<type>>".to_string()]);
    }

    #[test]
    fn allow_security_dot_offers_all_types_and_closes_angle() {
        let line = "#allow<security.";
        let items =
            directive_completions_at(line, line.len(), 0, &load_locale("en")).expect("second step");
        let labels = labels(&items);

        for expected in [
            "cidr", "ipv4", "ipv6", "uuid", "port", "url", "mac", "regex",
        ] {
            assert!(
                labels.iter().any(|label| label == expected),
                "missing {expected:?} in {labels:?}"
            );
        }

        let cidr = items
            .iter()
            .find(|item| item.label == "cidr")
            .expect("cidr completion");
        match cidr.text_edit.as_ref() {
            Some(CompletionTextEdit::Edit(edit)) => assert_eq!(edit.new_text, "cidr>"),
            _ => panic!("completion must replace the type prefix"),
        }
    }

    #[test]
    fn allow_security_category_dot_offers_all_and_rules() {
        let line = "#allow<security.ipv4.";
        let items = directive_completions_at(line, line.len(), 0, &load_locale("en"))
            .expect("rule completions");
        let labels = labels(&items);
        assert!(labels.contains(&"all".to_string()));
        for expected in ["metadata", "link_local", "loopback_alt", "test_net"] {
            assert!(labels.contains(&expected.to_string()), "missing {expected}");
        }
        assert_eq!(
            labels.len(),
            1 + ytl_core::directives::security_rules_for("ipv4").len()
        );
        let metadata = items
            .iter()
            .find(|item| item.label == "metadata")
            .expect("metadata completion");
        assert_eq!(metadata.filter_text.as_deref(), Some("ipv4.metadata"));
        match metadata.text_edit.as_ref() {
            Some(CompletionTextEdit::Edit(edit)) => assert_eq!(edit.new_text, "metadata>"),
            _ => panic!("completion must replace the rule prefix"),
        }
    }

    #[test]
    fn allow_security_granular_rule_filters_and_respects_closing_angle() {
        let partial = "#allow<security.ipv4.me";
        let items = directive_completions_at(partial, partial.len(), 0, &load_locale("en"))
            .expect("filtered rule completion");
        assert_eq!(labels(&items), vec!["metadata".to_string()]);

        let closed = "#allow<security.ipv4.>";
        let cursor = closed.find('>').unwrap();
        let items = directive_completions_at(closed, cursor, 0, &load_locale("en"))
            .expect("closed rule completion");
        let metadata = items
            .iter()
            .find(|item| item.label == "metadata")
            .expect("metadata completion");
        match metadata.text_edit.as_ref() {
            Some(CompletionTextEdit::Edit(edit)) => assert_eq!(edit.new_text, "metadata"),
            _ => panic!("completion must replace the rule prefix"),
        }
    }

    #[test]
    fn at_sign_offers_boolean_constants_and_replaces_prefix() {
        let text = "Block:\n    enabled @";
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        let uri: Uri = "file:///tmp/boolean_completion.ytl"
            .parse()
            .expect("static URI must be valid");
        let line = text.lines().nth(1).unwrap();
        let items = get_completions(
            &cst,
            Position {
                line: 1,
                character: line.encode_utf16().count() as u32,
            },
            text,
            &uri,
            None,
            &load_locale("en"),
        );

        assert_eq!(
            labels(&items),
            vec!["@true", "@false", "@null", "@nil", "@none", "@NaN", "@Inf"]
        );
        for item in &items {
            assert_eq!(item.kind, Some(CompletionItemKind::CONSTANT));
            assert!(
                item.detail
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains("constant")
            );
        }
        assert_eq!(
            items[0].detail.as_deref(),
            Some("Boolean constant `@true`")
        );
        assert_eq!(items[2].detail.as_deref(), Some("Constant `@null`"));
        match items[0].text_edit.as_ref() {
            Some(CompletionTextEdit::Edit(edit)) => {
                assert_eq!(edit.range.start.character, 12);
                assert_eq!(edit.range.end.character, 13);
                assert_eq!(edit.new_text, "@true");
            }
            _ => panic!("constant completion must replace the @ prefix"),
        }

        let partial = boolean_literal_completions_at(
            "    enabled @f",
            "    enabled @f".len(),
            1,
            &load_locale("en"),
        )
        .expect("partial constant completion");
        assert_eq!(labels(&partial), vec!["@false"]);

        let upper = boolean_literal_completions_at("Call(@T", 7, 0, &load_locale("en"))
            .expect("case-insensitive constant completion");
        assert_eq!(labels(&upper), vec!["@true"]);

        let nullish = boolean_literal_completions_at("value @n", 8, 0, &load_locale("en"))
            .expect("nullish and NaN completions");
        assert_eq!(labels(&nullish), vec!["@null", "@nil", "@none", "@NaN"]);

        let nan = boolean_literal_completions_at("value @Na", 9, 0, &load_locale("en"))
            .expect("NaN completion");
        assert_eq!(labels(&nan), vec!["@NaN"]);

        let infinity = boolean_literal_completions_at("value @i", 8, 0, &load_locale("en"))
            .expect("Inf completion");
        assert_eq!(labels(&infinity), vec!["@Inf"]);
    }

    #[test]
    fn removal_completion_suggests_declared_array_elements() {
        let text = concat!(
            "Merge:\n",
            "    FLOAT [23.21, 324.2, 11.1]\n",
            "    -FLOAT [",
        );
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        let uri: Uri = "file:///tmp/removal_completion.ytl"
            .parse()
            .expect("static URI must be valid");
        let line = text.lines().nth(2).unwrap();
        let items = get_completions(
            &cst,
            Position {
                line: 2,
                character: line.encode_utf16().count() as u32,
            },
            text,
            &uri,
            None,
            &load_locale("en"),
        );

        assert_eq!(labels(&items), vec!["23.21", "324.2", "11.1"]);
        assert!(items.iter().all(|item| item.kind == Some(CompletionItemKind::VALUE)));
        match items[0].text_edit.as_ref() {
            Some(CompletionTextEdit::Edit(edit)) => {
                assert_eq!(edit.range.start.line, 2);
                assert_eq!(edit.range.start.character, line.encode_utf16().count() as u32);
                assert_eq!(edit.new_text, "23.21");
            }
            _ => panic!("removal completion must insert the selected element"),
        }
    }

    #[test]
    fn removal_completion_filters_and_skips_already_listed_elements() {
        let text = concat!(
            "Merge:\n",
            "    FLOAT [23.21, 324.2, 11.1]\n",
            "    -FLOAT [11.1, 32",
        );
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        let uri: Uri = "file:///tmp/removal_completion_filter.ytl"
            .parse()
            .expect("static URI must be valid");
        let line = text.lines().nth(2).unwrap();
        let items = get_completions(
            &cst,
            Position {
                line: 2,
                character: line.encode_utf16().count() as u32,
            },
            text,
            &uri,
            None,
            &load_locale("en"),
        );

        assert_eq!(labels(&items), vec!["324.2"]);
        match items[0].text_edit.as_ref() {
            Some(CompletionTextEdit::Edit(edit)) => {
                assert_eq!(edit.range.start.character, 18);
                assert_eq!(edit.range.end.character, 20);
                assert_eq!(edit.new_text, "324.2");
            }
            _ => panic!("removal completion must replace the partial element"),
        }
    }

    #[test]
    fn removal_completion_finds_overlay_declarations_in_realm_and_inheritance() {
        let cases = [
            (
                concat!(
                    "Boss:\n",
                    "    FLOAT [23.21, 324.2, 11.1]\n",
                    "    Realm \"Hard\":\n",
                    "        -FLOAT [",
                ),
                3usize,
                vec!["23.21", "324.2", "11.1"],
            ),
            (
                concat!(
                    "Player:\n",
                    "    INT [1, 24]\n",
                    "Player1{Player}:\n",
                    "    -INT [",
                ),
                3usize,
                vec!["1", "24"],
            ),
        ];

        for (text, line_index, expected) in cases {
            let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
            let uri: Uri = "file:///tmp/removal_completion_overlay.ytl"
                .parse()
                .expect("static URI must be valid");
            let line = text.lines().nth(line_index).unwrap();
            let items = get_completions(
                &cst,
                Position {
                    line: line_index as u32,
                    character: line.encode_utf16().count() as u32,
                },
                text,
                &uri,
                None,
                &load_locale("en"),
            );
            assert_eq!(labels(&items), expected, "unexpected completion for {text:?}");
        }
    }

    #[test]
    fn at_sign_does_not_complete_emails_comments_or_type_positions() {
        for line in [
            "mail > email user@",
            "url > url https://user@",
            "field_@",
            "// @",
            "# @",
            "field > @",
        ] {
            assert!(
                boolean_literal_completions_at(line, line.len(), 0, &load_locale("en")).is_none(),
                "unexpected boolean completion for {line:?}"
            );
        }
        let items = boolean_literal_completions_at(
            "field > bool @",
            "field > bool @".len(),
            0,
            &load_locale("en"),
        )
        .expect("constant value after type");
        assert_eq!(
            labels(&items),
            vec!["@true", "@false", "@null", "@nil", "@none", "@NaN", "@Inf"]
        );
    }
}
