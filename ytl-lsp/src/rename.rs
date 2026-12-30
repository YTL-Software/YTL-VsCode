use std::collections::HashMap;
use std::path::Path;

use rowan::{SyntaxToken, TextRange, TextSize};
use tower_lsp_server::ls_types::{Position, Range, TextEdit, Uri, WorkspaceEdit};
use ytl_core::cst_validator::offset_to_position;
use ytl_core::locales::Locale;
use ytl_core::syntax::{SyntaxNode, YtlKind, YtlLanguage};
use ytl_core::templates::is_template_type;

use crate::code_lens::{self, ProjectDocument, TemplateDeclaration};
use crate::hover::position_to_offset;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SymbolKind {
    Template,
    Realm,
    Block,
    Field,
}

#[derive(Clone, Debug)]
struct RenameTarget {
    kind: SymbolKind,
    name: String,
    range: Range,
    scope: String,
    template: Option<TemplateDeclaration>,
}

pub fn prepare_rename(cst: &SyntaxNode, text: &str, position: Position) -> Option<Range> {
    resolve_target(cst, text, position).map(|target| target.range)
}

pub fn rename(
    cst: &SyntaxNode,
    text: &str,
    uri: &Uri,
    position: Position,
    new_name: &str,
    open_documents: &[ProjectDocument],
    root_path: Option<&Path>,
    locale: &Locale,
) -> Result<WorkspaceEdit, String> {
    if !is_valid_rename_identifier(new_name) {
        return Err(format!(
            "{}\n{}",
            locale.rename_invalid_name,
            locale.rename_invalid_name_msg.replacen("{}", new_name, 1)
        ));
    }

    let Some(target) = resolve_target(cst, text, position) else {
        return Err(format!(
            "{}\n{}",
            locale.rename_not_renameable, locale.rename_not_renameable_msg
        ));
    };

    let mut changes: HashMap<Uri, Vec<TextEdit>> = HashMap::new();

    if target.kind == SymbolKind::Template {
        let documents =
            code_lens::collect_project_documents(cst, text, uri, open_documents, root_path);
        let locations = code_lens::collect_template_occurrences(
            &documents,
            target
                .template
                .as_ref()
                .expect("template target must carry a declaration"),
            Some(uri),
        );
        let string_spans: HashMap<String, Vec<(usize, usize)>> = documents
            .iter()
            .map(|document| {
                (
                    document.uri.as_str().to_string(),
                    string_spans(&document.text),
                )
            })
            .collect();

        for location in locations {
            let Some(document) = documents
                .iter()
                .find(|document| document.uri == location.uri)
            else {
                continue;
            };
            let Some(start) = position_to_byte(&document.text, location.range.start) else {
                continue;
            };
            let Some(end) = position_to_byte(&document.text, location.range.end) else {
                continue;
            };
            let spans = string_spans
                .get(document.uri.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if range_inside_spans(start, end, spans) {
                continue;
            }
            changes
                .entry(location.uri.clone())
                .or_default()
                .push(TextEdit {
                    range: location.range,
                    new_text: new_name.to_string(),
                });
        }
    } else {
        let spans = string_spans(text);
        let occurrences = collect_generic_occurrences(cst, &target, &spans);
        let edits = changes.entry(uri.clone()).or_default();
        for range in occurrences {
            edits.push(TextEdit {
                range: rowan_range_to_lsp(text, range),
                new_text: new_name.to_string(),
            });
        }
    }

    for edits in changes.values_mut() {
        normalize_edits(edits);
    }

    Ok(WorkspaceEdit {
        changes: Some(changes),
        document_changes: None,
        change_annotations: None,
    })
}

fn resolve_target(cst: &SyntaxNode, text: &str, position: Position) -> Option<RenameTarget> {
    let offset = position_to_offset(cst, position)?;
    let offset_usize = usize::from(offset);
    let token = token_at_offset(cst, offset)?;

    let token_kind = token.kind();
    if matches!(
        token_kind,
        YtlKind::Whitespace
            | YtlKind::Comment
            | YtlKind::TemplateKeyword
            | YtlKind::TemplateParam
            | YtlKind::TemplateParamType
            | YtlKind::TemplateParamTypeMarker
            | YtlKind::ConstKeyword
            | YtlKind::Error
    ) {
        return None;
    }

    let line_start = text[..offset_usize]
        .rfind('\n')
        .map_or(0, |index| index + 1);
    let line_end = text[offset_usize..]
        .find('\n')
        .map_or(text.len(), |index| offset_usize + index);
    let line = text[line_start..line_end].trim_start();
    if line.starts_with("#allow") {
        return None;
    }

    if let Some(realm) = realm_target_from_token(&token, text) {
        return Some(realm);
    }

    let spans = string_spans(text);
    if offset_inside_spans(offset_usize, &spans) {
        return None;
    }

    if matches!(
        token_kind,
        YtlKind::TemplateName | YtlKind::TemplateCallName
    ) {
        if let Some(symbol) = code_lens::template_symbol_at(cst, position) {
            let template = symbol
                .declaration
                .clone()
                .unwrap_or_else(|| TemplateDeclaration {
                    name: symbol.name.clone(),
                    range: symbol.range,
                    arity: symbol.arity,
                    param_types: Vec::new(),
                });
            return Some(RenameTarget {
                kind: SymbolKind::Template,
                name: symbol.name,
                range: rowan_range_to_lsp(text, symbol.range),
                scope: String::new(),
                template: Some(template),
            });
        }
        return None;
    }

    match token_kind {
        YtlKind::FieldName => resolve_field_target(&token, text),
        YtlKind::BlockName => resolve_block_target(&token, text),
        YtlKind::Reference => resolve_reference_target(&token, text, offset_usize),
        _ => None,
    }
}

fn resolve_field_target(token: &SyntaxToken<YtlLanguage>, text: &str) -> Option<RenameTarget> {
    let parent = token.parent()?;
    if !matches!(parent.kind(), YtlKind::Field | YtlKind::ConstKeyword) {
        return None;
    }

    let name = token.text().trim();
    if name.is_empty() || is_keyword(name) {
        return None;
    }

    Some(RenameTarget {
        kind: SymbolKind::Field,
        name: name.to_string(),
        range: rowan_range_to_lsp(text, token.text_range()),
        scope: field_scope(&parent),
        template: None,
    })
}

fn resolve_block_target(token: &SyntaxToken<YtlLanguage>, text: &str) -> Option<RenameTarget> {
    let parent = token.parent()?;
    let raw = token.text().trim();
    if raw.is_empty() || raw.starts_with('"') || is_keyword(raw) {
        return None;
    }

    match parent.kind() {
        YtlKind::Block | YtlKind::BlockParents => Some(RenameTarget {
            kind: SymbolKind::Block,
            name: raw.to_string(),
            range: rowan_range_to_lsp(text, token.text_range()),
            scope: String::new(),
            template: None,
        }),
        _ => None,
    }
}

fn resolve_reference_target(
    token: &SyntaxToken<YtlLanguage>,
    text: &str,
    offset: usize,
) -> Option<RenameTarget> {
    let token_start = usize::from(token.text_range().start());
    let relative = offset.saturating_sub(token_start);
    let segments = reference_segments(token.text());
    let index = segments.iter().position(|(start, end, _)| {
        relative >= *start && (relative < *end || (relative == *end && *end > *start))
    })?;
    let (seg_start, seg_end, name) = &segments[index];
    if name.is_empty() {
        return None;
    }

    let range = TextRange::new(
        token.text_range().start() + TextSize::from(*seg_start as u32),
        token.text_range().start() + TextSize::from(*seg_end as u32),
    );
    if index + 1 == segments.len() {
        let scope = segments[..index]
            .iter()
            .map(|(_, _, part)| *part)
            .collect::<Vec<_>>()
            .join(".");
        Some(RenameTarget {
            kind: SymbolKind::Field,
            name: (*name).to_string(),
            range: rowan_range_to_lsp(text, range),
            scope,
            template: None,
        })
    } else {
        Some(RenameTarget {
            kind: SymbolKind::Block,
            name: (*name).to_string(),
            range: rowan_range_to_lsp(text, range),
            scope: String::new(),
            template: None,
        })
    }
}

fn realm_target_from_token(token: &SyntaxToken<YtlLanguage>, text: &str) -> Option<RenameTarget> {
    let parent = token.parent()?;
    if parent.kind() != YtlKind::Realm {
        return None;
    }
    let (name, range) = realm_name_from_token(token)?;
    Some(RenameTarget {
        kind: SymbolKind::Realm,
        name,
        range: rowan_range_to_lsp(text, range),
        scope: String::new(),
        template: None,
    })
}

fn realm_name_from_token(token: &SyntaxToken<YtlLanguage>) -> Option<(String, TextRange)> {
    let raw = token.text();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "Realm" || trimmed == ":" {
        return None;
    }

    if trimmed.starts_with('"') || trimmed.ends_with('"') {
        if trimmed.starts_with("\"\"\"") || trimmed.ends_with("\"\"\"") {
            return None;
        }
        let open = raw.find('"')?;
        let close = raw.rfind('"')?;
        if close <= open {
            return None;
        }
        let inner = &raw[open + 1..close];
        if inner.is_empty() || inner.contains('"') || inner.contains('\n') || inner.contains('\r') {
            return None;
        }
        let start = token.text_range().start() + TextSize::from((open + 1) as u32);
        let end = token.text_range().start() + TextSize::from(close as u32);
        return Some((inner.to_string(), TextRange::new(start, end)));
    }

    let leading = raw.len() - raw.trim_start().len();
    let trailing = raw.trim_end().len();
    let start = token.text_range().start() + TextSize::from(leading as u32);
    let end = token.text_range().start() + TextSize::from(trailing as u32);
    Some((trimmed.to_string(), TextRange::new(start, end)))
}

fn collect_generic_occurrences(
    cst: &SyntaxNode,
    target: &RenameTarget,
    spans: &[(usize, usize)],
) -> Vec<TextRange> {
    let mut ranges = Vec::new();
    match target.kind {
        SymbolKind::Template => {}
        SymbolKind::Realm => {
            for node in cst
                .descendants()
                .filter(|node| node.kind() == YtlKind::Realm)
            {
                for token in node
                    .children_with_tokens()
                    .filter_map(|element| element.into_token())
                    .filter(|token| token.kind() == YtlKind::BlockName)
                {
                    if let Some((name, range)) = realm_name_from_token(&token) {
                        if name == target.name {
                            ranges.push(range);
                        }
                    }
                }
            }
        }
        SymbolKind::Block => {
            for element in cst.descendants_with_tokens() {
                let Some(token) = element.into_token() else {
                    continue;
                };
                if token_in_spans(&token, spans) {
                    continue;
                }
                match token.kind() {
                    YtlKind::BlockName => {
                        let Some(parent) = token.parent() else {
                            continue;
                        };
                        let is_block_declaration = parent.kind() == YtlKind::Block;
                        let is_parent_reference = parent.kind() == YtlKind::BlockParents;
                        if (is_block_declaration || is_parent_reference)
                            && token.text().trim() == target.name
                        {
                            ranges.push(token.text_range());
                        }
                    }
                    YtlKind::Reference => {
                        let segments = reference_segments(token.text());
                        for (start, end, name) in
                            segments.iter().take(segments.len().saturating_sub(1))
                        {
                            if *name == target.name && end > start {
                                ranges.push(TextRange::new(
                                    token.text_range().start() + TextSize::from(*start as u32),
                                    token.text_range().start() + TextSize::from(*end as u32),
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        SymbolKind::Field => {
            for element in cst.descendants_with_tokens() {
                let Some(token) = element.into_token() else {
                    continue;
                };
                if token_in_spans(&token, spans) {
                    continue;
                }
                match token.kind() {
                    YtlKind::FieldName => {
                        let Some(parent) = token.parent() else {
                            continue;
                        };
                        if !matches!(parent.kind(), YtlKind::Field | YtlKind::ConstKeyword) {
                            continue;
                        }
                        let name = token.text().trim();
                        if name == target.name
                            && !is_keyword(name)
                            && field_scope(&parent) == target.scope
                        {
                            ranges.push(token.text_range());
                        }
                    }
                    YtlKind::Reference => {
                        let segments = reference_segments(token.text());
                        let Some((_, _, field_name)) = segments.last() else {
                            continue;
                        };
                        if *field_name != target.name {
                            continue;
                        }
                        let prefix = segments[..segments.len() - 1]
                            .iter()
                            .map(|(_, _, part)| *part)
                            .collect::<Vec<_>>()
                            .join(".");
                        if prefix != target.scope {
                            continue;
                        }
                        let (start, end, _) = segments.last().unwrap();
                        if end > start {
                            ranges.push(TextRange::new(
                                token.text_range().start() + TextSize::from(*start as u32),
                                token.text_range().start() + TextSize::from(*end as u32),
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    ranges.sort_by_key(|range| (range.start(), range.end()));
    ranges.dedup();
    ranges
}

fn field_scope(node: &SyntaxNode) -> String {
    let mut block_names = Vec::new();
    let mut realm_name: Option<String> = None;
    let mut current = node.parent();

    while let Some(ancestor) = current {
        match ancestor.kind() {
            YtlKind::Block => {
                if let Some(name) = first_block_name(&ancestor) {
                    block_names.push(name);
                }
            }
            YtlKind::Realm => {
                if realm_name.is_none() {
                    realm_name = realm_names(&ancestor).into_iter().next();
                }
            }
            YtlKind::TemplateDecl => {
                if block_names.is_empty() && realm_name.is_none() {
                    if let Some(name) = template_name(&ancestor) {
                        return format!("template:{}", name);
                    }
                }
            }
            _ => {}
        }
        current = ancestor.parent();
    }

    if !block_names.is_empty() {
        block_names.reverse();
        block_names.join(".")
    } else if let Some(name) = realm_name {
        format!("realm:{}", name)
    } else {
        String::new()
    }
}

fn realm_names(realm: &SyntaxNode) -> Vec<String> {
    realm
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::BlockName)
        .filter_map(|token| realm_name_from_token(&token).map(|(name, _)| name))
        .collect()
}

fn first_block_name(block: &SyntaxNode) -> Option<String> {
    block
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .find(|token| token.kind() == YtlKind::BlockName)
        .map(|token| token.text().trim().to_string())
        .filter(|name| !name.is_empty())
}

fn template_name(node: &SyntaxNode) -> Option<String> {
    node.children_with_tokens()
        .filter_map(|element| element.into_token())
        .find(|token| token.kind() == YtlKind::TemplateName)
        .map(|token| token.text().trim().to_string())
        .filter(|name| !name.is_empty())
}

fn reference_segments(raw: &str) -> Vec<(usize, usize, &str)> {
    let Some(body) = raw.strip_prefix('*') else {
        return Vec::new();
    };
    let base = raw.len() - body.len();
    let mut segments = Vec::new();
    let mut start = base;
    for (index, ch) in body.char_indices() {
        if ch == '.' {
            let end = base + index;
            if end > start {
                segments.push((start, end, &raw[start..end]));
            }
            start = end + 1;
        }
    }
    if raw.len() > start {
        segments.push((start, raw.len(), &raw[start..]));
    }
    segments
}

fn token_at_offset(cst: &SyntaxNode, offset: TextSize) -> Option<SyntaxToken<YtlLanguage>> {
    let at = cst.token_at_offset(offset);
    let left = at.clone().left_biased();
    if let Some(token) = &left {
        if token.text_range().end() == offset
            && matches!(
                token.kind(),
                YtlKind::TemplateName
                    | YtlKind::TemplateCallName
                    | YtlKind::TemplateParam
                    | YtlKind::TemplateParamType
                    | YtlKind::FieldName
                    | YtlKind::BlockName
                    | YtlKind::Reference
            )
        {
            return Some(token.clone());
        }
    }
    at.clone()
        .right_biased()
        .filter(|token| token.text_range().start() <= offset && offset < token.text_range().end())
        .or_else(|| {
            left.filter(|token| {
                token.text_range().start() <= offset && offset <= token.text_range().end()
            })
        })
}

fn is_keyword(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "template" | "realm" | "include" | "const"
    )
}

fn is_valid_rename_identifier(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    if !chars.all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '-') {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if is_keyword(name)
        || matches!(lower.as_str(), "true" | "false" | "email")
        || is_template_type(&lower)
    {
        return false;
    }
    true
}

fn string_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut index = 0usize;
    while index < text.len() {
        if text[index..].starts_with("\"\"\"") {
            let start = index;
            index += 3;
            let mut escaped = false;
            while index < text.len() {
                if !escaped && text[index..].starts_with("\"\"\"") {
                    index += 3;
                    break;
                }
                let ch = text[index..].chars().next().unwrap();
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                }
                index += ch.len_utf8();
            }
            spans.push((start, index));
            continue;
        }
        if text[index..].starts_with('"') {
            let start = index;
            index += 1;
            let mut escaped = false;
            while index < text.len() {
                let ch = text[index..].chars().next().unwrap();
                index += ch.len_utf8();
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    break;
                }
            }
            spans.push((start, index));
            continue;
        }
        let ch = text[index..].chars().next().unwrap();
        index += ch.len_utf8();
    }
    spans
}

fn offset_inside_spans(offset: usize, spans: &[(usize, usize)]) -> bool {
    spans
        .iter()
        .any(|&(start, end)| offset >= start && offset < end)
}

fn range_inside_spans(start: usize, end: usize, spans: &[(usize, usize)]) -> bool {
    spans
        .iter()
        .any(|&(span_start, span_end)| start < span_end && end > span_start)
}

fn token_in_spans(token: &SyntaxToken<YtlLanguage>, spans: &[(usize, usize)]) -> bool {
    let start = usize::from(token.text_range().start());
    let end = usize::from(token.text_range().end());
    range_inside_spans(start, end, spans)
}

fn rowan_range_to_lsp(text: &str, range: TextRange) -> Range {
    Range {
        start: offset_to_position(text, range.start()),
        end: offset_to_position(text, range.end()),
    }
}

fn position_to_byte(text: &str, position: Position) -> Option<usize> {
    let mut line_start = 0usize;
    let mut line = 0u32;
    while line < position.line {
        let index = text[line_start..].find('\n')?;
        line_start += index + 1;
        line += 1;
    }
    let line_end = text[line_start..]
        .find('\n')
        .map_or(text.len(), |index| line_start + index);
    let line_text = &text[line_start..line_end];
    let line_text = line_text.strip_suffix('\r').unwrap_or(line_text);

    let mut utf16 = 0u32;
    for (index, ch) in line_text.char_indices() {
        if utf16 >= position.character {
            return Some(line_start + index);
        }
        utf16 += ch.len_utf16() as u32;
    }
    Some(line_start + line_text.len())
}

fn normalize_edits(edits: &mut Vec<TextEdit>) {
    edits.sort_by(|a, b| {
        (
            a.range.start.line,
            a.range.start.character,
            a.range.end.line,
            a.range.end.character,
        )
            .cmp(&(
                b.range.start.line,
                b.range.start.character,
                b.range.end.line,
                b.range.end.character,
            ))
    });

    let mut normalized: Vec<TextEdit> = Vec::with_capacity(edits.len());
    for edit in edits.drain(..) {
        if let Some(last) = normalized.last() {
            let last_start = (last.range.start.line, last.range.start.character);
            let last_end = (last.range.end.line, last.range.end.character);
            let edit_start = (edit.range.start.line, edit.range.start.character);
            let edit_end = (edit.range.end.line, edit.range.end.character);
            if edit_start == last_start && edit_end == last_end {
                continue;
            }
            if edit_start < last_end {
                continue;
            }
        }
        normalized.push(edit);
    }
    *edits = normalized;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code_lens::template_references_at;
    use ytl_core::cst_parser::parse_to_cst;
    use ytl_core::lexer::tokenize;
    use ytl_core::locales::load_locale;

    fn parse(text: &str) -> SyntaxNode {
        SyntaxNode::new_root(parse_to_cst(&tokenize(text)))
    }

    fn uri() -> Uri {
        "file:///ytl-lsp/tests/rename.ytl".parse().unwrap()
    }

    fn position(line: u32, character: u32) -> Position {
        Position { line, character }
    }

    #[test]
    fn prepare_rename_returns_exact_template_name_range() {
        let text = "Template server(ip > string):\n    host ip\n";
        let cst = parse(text);
        let range = prepare_rename(&cst, text, position(0, "Template ".len() as u32))
            .expect("template name should be renameable");

        assert_eq!(range.start, position(0, 9));
        assert_eq!(range.end, position(0, 15));
        assert!(prepare_rename(&cst, text, position(0, 1)).is_none());
    }

    #[test]
    fn prepare_rename_rejects_strings_builtin_types_and_directives() {
        let text = concat!(
            "Template c(ip > string):\n",
            "    host \"edge\"\n",
            "    note \"\"\"\n",
            "    edge: server(\"127.0.0.1\")\n",
            "    \"\"\"\n",
            "    port > port 8080\n",
            "    addr > ipv4 1.1.1.1\n",
            "    edge: c(\"127.0.0.1\")\n",
            "#allow<security.port>\n",
        );
        let cst = parse(text);

        assert!(prepare_rename(&cst, text, position(0, "Template c(ip > ".len() as u32)).is_none());
        assert!(prepare_rename(&cst, text, position(1, 11)).is_none());
        assert!(prepare_rename(&cst, text, position(3, 12)).is_none());
        assert!(prepare_rename(&cst, text, position(5, 13)).is_none());
        assert!(prepare_rename(&cst, text, position(6, 13)).is_none());
        assert!(prepare_rename(&cst, text, position(8, 3)).is_none());
        assert!(prepare_rename(&cst, text, position(7, 11)).is_some());
    }

    #[test]
    fn rename_template_updates_declaration_and_calls_only() {
        let text = concat!(
            "Template server(ip > string):\n",
            "    host ip\n",
            "\n",
            "Сервер: server(\"127.0.0.1\")\n",
            "Точка: server(\"127.0.0.2\")\n",
            "Строка: \"edge: server(\\\"127.0.0.1\\\")\"\n",
            "Многострочно: \"\"\"\n",
            "edge: server(\"10.0.0.1\")\n",
            "\"\"\"\n",
            "После: server(\"10.0.0.2\")\n",
        );
        let cst = parse(text);
        let edit = rename(
            &cst,
            text,
            &uri(),
            position(0, "Template ".len() as u32),
            "renamed",
            &[],
            None,
            &load_locale("en"),
        )
        .expect("template rename must succeed");

        let edits = edit
            .changes
            .as_ref()
            .and_then(|changes| changes.get(&uri()))
            .expect("edits for current document");
        assert_eq!(
            edits.len(),
            4,
            "declaration and three real calls: {edits:?}"
        );
        assert_eq!(edits[0].range.start, position(0, 9));
        assert_eq!(edits[0].range.end, position(0, 15));
        assert_eq!(edits[1].range.start, position(3, 8));
        assert_eq!(edits[1].range.end, position(3, 14));
        assert_eq!(edits[2].range.start, position(4, 7));
        assert_eq!(edits[2].range.end, position(4, 13));
        assert_eq!(edits[3].range.start, position(9, 7));
        assert_eq!(edits[3].range.end, position(9, 13));
        assert!(edits.iter().all(|edit| edit.new_text == "renamed"));
        assert!(!edits.iter().any(|edit| edit.range.start.line == 5));
        assert!(!edits.iter().any(|edit| edit.range.start.line == 7));
    }

    #[test]
    fn rename_rejects_invalid_new_names_with_localized_errors() {
        let text = "Template server(ip > string):\n    host ip\n\nEdge: server(\"127.0.0.1\")\n";
        let cst = parse(text);
        let en = load_locale("en");
        let ru = load_locale("ru");
        let invalid = [
            "", "bad name", "bad:name", "bad>name", "\"bad\"", "Template", "ipv4", "port",
        ];

        for name in invalid {
            let en_error = rename(&cst, text, &uri(), position(0, 9), name, &[], None, &en)
                .expect_err("invalid name must fail");
            assert!(!en_error.is_empty());
            assert!(en_error.contains(&en.rename_invalid_name));

            let ru_error = rename(&cst, text, &uri(), position(0, 9), name, &[], None, &ru)
                .expect_err("invalid name must fail");
            assert!(ru_error.contains(&ru.rename_invalid_name));
        }

        let renamed = rename(
            &cst,
            text,
            &uri(),
            position(0, 9),
            "Новый_сервер",
            &[],
            None,
            &ru,
        )
        .expect("valid cyrillic identifier must be accepted");
        assert!(renamed.changes.is_some());
    }

    #[test]
    fn rename_handles_blocks_fields_and_realms() {
        let block_text = concat!(
            "Server:\n",
            "    port 8080\n",
            "Client:\n",
            "    port *Server.port\n",
            "    link \"port *Server.port\"\n",
        );
        let cst = parse(block_text);
        let block_edit = rename(
            &cst,
            block_text,
            &uri(),
            position(0, 1),
            "Node",
            &[],
            None,
            &load_locale("en"),
        )
        .unwrap();
        let block_edits = block_edit.changes.unwrap().remove(&uri()).unwrap();
        assert_eq!(block_edits.len(), 2);
        assert_eq!(block_edits[0].range.start, position(0, 0));
        assert_eq!(block_edits[1].range.start, position(3, 10));

        let field_edit = rename(
            &cst,
            block_text,
            &uri(),
            position(1, 5),
            "listen",
            &[],
            None,
            &load_locale("en"),
        )
        .unwrap();
        let field_edits = field_edit.changes.unwrap().remove(&uri()).unwrap();
        assert_eq!(field_edits.len(), 2);
        assert_eq!(field_edits[0].range.start, position(1, 4));
        assert_eq!(field_edits[1].range.start, position(3, 17));

        let realm_text = "Server:\n    Realm \"prod\":\n        port 443\n";
        let realm_cst = parse(realm_text);
        let realm_range = prepare_rename(&realm_cst, realm_text, position(1, 12))
            .expect("realm name should be renameable");
        assert_eq!(realm_range.start, position(1, 11));
        assert_eq!(realm_range.end, position(1, 15));
        let realm_edit = rename(
            &realm_cst,
            realm_text,
            &uri(),
            position(1, 12),
            "stage",
            &[],
            None,
            &load_locale("en"),
        )
        .unwrap();
        let realm_edits = realm_edit.changes.unwrap().remove(&uri()).unwrap();
        assert_eq!(realm_edits.len(), 1);
        assert_eq!(realm_edits[0].range, realm_range);
    }

    #[test]
    fn template_rename_ignores_fields_parameters_and_strings_with_same_name() {
        let text = concat!(
            "Template server(name > string):\n",
            "    host name\n",
            "\n",
            "C:\n",
            "    server > ipv4.port 1.1.1.1:80\n",
            "    link \"server: server(\\\"127.0.0.1\\\")\"\n",
            "    note \"\"\"\n",
            "    server: server(\"127.0.0.1\")\n",
            "    \"\"\"\n",
            "\n",
            "Edge: server(\"127.0.0.1\")\n",
        );
        let cst = parse(text);
        let edit = rename(
            &cst,
            text,
            &uri(),
            position(0, "Template ".len() as u32),
            "renamed",
            &[],
            None,
            &load_locale("en"),
        )
        .expect("template rename must succeed");

        let edits = edit.changes.unwrap().remove(&uri()).unwrap();
        assert_eq!(edits.len(), 2, "declaration and real call only: {edits:?}");
        assert_eq!(edits[0].range.start, position(0, 9));
        assert_eq!(edits[0].range.end, position(0, 15));
        assert_eq!(edits[1].range.start, position(10, 6));
        assert_eq!(edits[1].range.end, position(10, 12));
    }

    #[test]
    fn template_overloads_bind_rename_and_references_by_call_arity() {
        let text = concat!(
            "Template server(ip > string, port > port, proto > string):\n",
            "    host ip\n",
            "    port port\n",
            "    proto proto\n",
            "\n",
            "Template server(ip > string):\n",
            "    host ip\n",
            "\n",
            "A: server(\"1.1.1.1\", 8080, \"tcp\")\n",
            "B: server(\"2.2.2.2\")\n",
            "\n",
            "C:\n",
            "    server > ipv4.port 1.1.1.1:80\n",
            "    link \"server: server(\\\"1.1.1.1\\\")\"\n",
        );
        let cst = parse(text);
        let locale = load_locale("en");

        let three_param_edit = rename(
            &cst,
            text,
            &uri(),
            position(0, "Template ".len() as u32),
            "server3",
            &[],
            None,
            &locale,
        )
        .unwrap();
        let three_param_edits = three_param_edit.changes.unwrap().remove(&uri()).unwrap();
        assert_eq!(three_param_edits.len(), 2, "{three_param_edits:?}");
        assert_eq!(three_param_edits[0].range.start, position(0, 9));
        assert_eq!(three_param_edits[1].range.start, position(8, 3));
        assert!(
            three_param_edits
                .iter()
                .all(|edit| edit.range.start.line != 5 && edit.range.start.line != 9)
        );

        let one_param_edit = rename(
            &cst,
            text,
            &uri(),
            position(5, "Template ".len() as u32),
            "server1",
            &[],
            None,
            &locale,
        )
        .unwrap();
        let one_param_edits = one_param_edit.changes.unwrap().remove(&uri()).unwrap();
        assert_eq!(one_param_edits.len(), 2, "{one_param_edits:?}");
        assert_eq!(one_param_edits[0].range.start, position(5, 9));
        assert_eq!(one_param_edits[1].range.start, position(9, 3));

        let call_edit = rename(
            &cst,
            text,
            &uri(),
            position(9, 4),
            "server1",
            &[],
            None,
            &locale,
        )
        .unwrap();
        let call_edits = call_edit.changes.unwrap().remove(&uri()).unwrap();
        assert_eq!(call_edits.len(), 2, "{call_edits:?}");
        assert_eq!(call_edits[0].range.start, position(5, 9));
        assert_eq!(call_edits[1].range.start, position(9, 3));

        let first_references =
            template_references_at(&cst, text, &uri(), position(0, 9), &[], None, true).unwrap();
        assert_eq!(first_references.len(), 2, "{first_references:?}");
        assert!(
            first_references
                .iter()
                .any(|location| location.range.start.line == 0)
        );
        assert!(
            first_references
                .iter()
                .any(|location| location.range.start.line == 8)
        );
        assert!(
            !first_references
                .iter()
                .any(|location| location.range.start.line == 5)
        );
        assert!(
            !first_references
                .iter()
                .any(|location| location.range.start.line == 9)
        );

        let second_references =
            template_references_at(&cst, text, &uri(), position(9, 4), &[], None, true).unwrap();
        assert_eq!(second_references.len(), 2, "{second_references:?}");
        assert!(
            second_references
                .iter()
                .any(|location| location.range.start.line == 5)
        );
        assert!(
            second_references
                .iter()
                .any(|location| location.range.start.line == 9)
        );
        assert!(
            !second_references
                .iter()
                .any(|location| location.range.start.line == 0)
        );
        assert!(
            !second_references
                .iter()
                .any(|location| location.range.start.line == 8)
        );
    }
}
