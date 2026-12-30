use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tower_lsp_server::ls_types::{
    CompletionItem, CompletionItemKind, CompletionTextEdit, Documentation, Location, MarkupContent,
    MarkupKind, Position, Range, TextEdit, Uri,
};
use ytl_core::cst_validator::offset_to_position;
use ytl_core::locales::Locale;
use ytl_core::syntax::{SyntaxNode, YtlKind};
use ytl_core::utils::{read_ytl_file, resolve_path};

const MAX_DEPTH: usize = 32;

fn fill_placeholders(template: &str, args: &[&str]) -> String {
    let mut result = template.to_string();
    for arg in args {
        result = result.replacen("{}", arg, 1);
    }
    result
}

#[derive(Clone)]
pub struct BlockDefinition {
    pub node: SyntaxNode,
    pub uri: Uri,
    pub text: Arc<String>,
}

#[derive(Clone)]
pub struct FieldDefinition {
    pub node: SyntaxNode,
    pub name: String,
    pub raw_value: String,
    pub uri: Uri,
    pub text: Arc<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedReference {
    pub raw: String,
    pub block_path: String,
    pub field: String,
}

#[derive(Clone)]
pub struct ResolvedReference {
    pub value: String,
    pub type_name: Option<String>,
    pub target: FieldDefinition,
    pub chain: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ReferenceError {
    pub message: String,
}

#[derive(Clone)]
pub struct ReferenceHit {
    pub parsed: ParsedReference,
    pub range: Range,
}

pub struct ReferenceIndex {
    blocks: HashMap<String, BlockDefinition>,
    top_level: Vec<String>,
    root_path: Option<PathBuf>,
    locale: Locale,
}

impl ReferenceIndex {
    pub fn build(
        cst: &SyntaxNode,
        text: &str,
        uri: &Uri,
        root_path: Option<&Path>,
        locale: &Locale,
    ) -> Self {
        let mut index = Self {
            blocks: HashMap::new(),
            top_level: Vec::new(),
            root_path: root_path.map(Path::to_path_buf),
            locale: locale.clone(),
        };

        let mut visited = HashSet::new();
        if let Some(path) = uri.to_file_path() {
            if let Ok(canonical) = path.canonicalize() {
                visited.insert(canonical);
            }
        }

        index.index_file(
            cst,
            Arc::new(text.to_string()),
            uri.clone(),
            &mut visited,
            0,
        );
        index.top_level.sort();
        index.top_level.dedup();
        index
    }

    pub fn resolve(&self, parsed: &ParsedReference) -> Result<ResolvedReference, ReferenceError> {
        let mut stack = Vec::new();
        self.resolve_inner(parsed, &mut stack)
    }

    pub fn fields_of(&self, block: &BlockDefinition) -> Vec<FieldDefinition> {
        block
            .node
            .children()
            .filter_map(|node| field_definition(&node, &block.uri, &block.text))
            .collect()
    }

    pub fn child_blocks_of(&self, block: &BlockDefinition) -> Vec<String> {
        block
            .node
            .children()
            .filter(|node| node.kind() == YtlKind::Block)
            .filter_map(|node| first_block_name(&node))
            .collect()
    }

    pub fn reference_completions(
        &self,
        cst: &SyntaxNode,
        text: &str,
        position: Position,
    ) -> Vec<CompletionItem> {
        let Some(context) = completion_context(text, position) else {
            return Vec::new();
        };
        if !is_code_position(cst, context.star_offset) {
            return Vec::new();
        }

        let replace_range = Range {
            start: offset_to_position(text, text_size(context.replace_start)),
            end: offset_to_position(text, text_size(context.cursor_offset)),
        };

        match context.block_path {
            Some(block_path) => {
                let Some(block) = self.blocks.get(&block_path) else {
                    return Vec::new();
                };

                let prefix = context.prefix.to_ascii_lowercase();
                let mut items = Vec::new();

                let mut fields = self.fields_of(block);
                fields.sort_by(|a, b| a.name.cmp(&b.name));
                for field in fields {
                    if !field.name.to_ascii_lowercase().starts_with(&prefix) {
                        continue;
                    }
                    let parsed = ParsedReference {
                        raw: format!("*{}.{}", block_path, field.name),
                        block_path: block_path.clone(),
                        field: field.name.clone(),
                    };
                    let resolved = self.resolve(&parsed).ok();
                    items.push(field_completion(
                        &field,
                        &block_path,
                        replace_range,
                        resolved.as_ref(),
                        &self.locale,
                    ));
                }

                let mut blocks = self.child_blocks_of(block);
                blocks.sort();
                blocks.dedup();
                for name in blocks {
                    if !name.to_ascii_lowercase().starts_with(&prefix) {
                        continue;
                    }
                    let full_path = format!("{}.{}", block_path, name);
                    items.push(CompletionItem {
                        label: name.clone(),
                        kind: Some(CompletionItemKind::CLASS),
                        detail: Some(
                            self.locale
                                .completion_block_detail
                                .replacen("{}", &full_path, 1),
                        ),
                        documentation: Some(Documentation::MarkupContent(MarkupContent {
                            kind: MarkupKind::Markdown,
                            value: self
                                .locale
                                .completion_block_doc
                                .replacen("{}", &full_path, 1),
                        })),
                        text_edit: Some(CompletionTextEdit::Edit(TextEdit {
                            range: replace_range,
                            new_text: format!("{}.", name),
                        })),
                        ..Default::default()
                    });
                }

                items
            }
            None => {
                let prefix = context.prefix.to_ascii_lowercase();
                self.top_level
                    .iter()
                    .filter(|name| name.to_ascii_lowercase().starts_with(&prefix))
                    .map(|name| CompletionItem {
                        label: name.clone(),
                        kind: Some(CompletionItemKind::CLASS),
                        detail: Some(self.locale.completion_block.clone()),
                        documentation: Some(Documentation::MarkupContent(MarkupContent {
                            kind: MarkupKind::Markdown,
                            value: self.locale.completion_block_doc.replacen("{}", name, 1),
                        })),
                        text_edit: Some(CompletionTextEdit::Edit(TextEdit {
                            range: replace_range,
                            new_text: format!("{}.", name),
                        })),
                        ..Default::default()
                    })
                    .collect()
            }
        }
    }

    pub fn reference_at(
        &self,
        cst: &SyntaxNode,
        text: &str,
        position: Position,
    ) -> Option<ReferenceHit> {
        reference_at(cst, text, position)
    }

    fn index_file(
        &mut self,
        cst: &SyntaxNode,
        text: Arc<String>,
        uri: Uri,
        visited: &mut HashSet<PathBuf>,
        depth: usize,
    ) {
        if depth > MAX_DEPTH {
            return;
        }

        self.index_blocks(cst, "", &uri, &text);

        let file_dir = uri
            .to_file_path()
            .and_then(|path| path.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));

        for path in referenced_paths(cst) {
            let target_path = resolve_path(&path, &file_dir, self.root_path.as_deref());
            let canonical = target_path
                .canonicalize()
                .unwrap_or_else(|_| target_path.clone());
            if !visited.insert(canonical) {
                continue;
            }

            if let Some((included_text, included_cst)) = read_ytl_file(&target_path) {
                let included_uri = Uri::from_file_path(&target_path)
                    .unwrap_or_else(|| "file:///unknown".parse().unwrap());
                self.index_file(
                    &included_cst,
                    Arc::new(included_text),
                    included_uri,
                    visited,
                    depth + 1,
                );
            }
        }
    }

    fn index_blocks(
        &mut self,
        node: &SyntaxNode,
        parent_path: &str,
        uri: &Uri,
        text: &Arc<String>,
    ) {
        for block in node
            .children()
            .filter(|child| child.kind() == YtlKind::Block)
        {
            self.index_block(&block, parent_path, uri, text);
        }
    }

    fn index_block(
        &mut self,
        block: &SyntaxNode,
        parent_path: &str,
        uri: &Uri,
        text: &Arc<String>,
    ) {
        let names = direct_block_names(block);
        for name in &names {
            let path = join_path(parent_path, name);
            self.blocks
                .entry(path.clone())
                .or_insert_with(|| BlockDefinition {
                    node: block.clone(),
                    uri: uri.clone(),
                    text: text.clone(),
                });
            if parent_path.is_empty() {
                self.top_level.push(name.clone());
            }
            self.index_blocks(block, &path, uri, text);
        }
    }

    fn resolve_inner(
        &self,
        parsed: &ParsedReference,
        stack: &mut Vec<String>,
    ) -> Result<ResolvedReference, ReferenceError> {
        if stack.len() >= MAX_DEPTH {
            return Err(ReferenceError {
                message: fill_placeholders(
                    &self.locale.reference_error_depth,
                    &[&MAX_DEPTH.to_string()],
                ),
            });
        }

        let block = self
            .blocks
            .get(&parsed.block_path)
            .ok_or_else(|| ReferenceError {
                message: fill_placeholders(
                    &self.locale.reference_error_block_not_found,
                    &[&parsed.block_path],
                ),
            })?;

        let field = find_direct_field(block, &parsed.field).ok_or_else(|| ReferenceError {
            message: fill_placeholders(
                &self.locale.reference_error_field_not_found,
                &[&parsed.field, &parsed.block_path],
            ),
        })?;

        let key = format!("{}.{}", parsed.block_path, parsed.field);
        if stack.iter().any(|seen| seen == &key) {
            let mut chain = stack.clone();
            chain.push(key);
            return Err(ReferenceError {
                message: fill_placeholders(
                    &self.locale.reference_error_cycle,
                    &[&chain.join(" -> ")],
                ),
            });
        }
        stack.push(key.clone());

        let result = (|| {
            let (own_type, raw_value) = split_typed(&field.raw_value);
            match parse_reference(&raw_value) {
                Some(inner) => {
                    let resolved = self.resolve_inner(&inner, stack)?;
                    if let (Some(expected), Some(actual)) = (&own_type, &resolved.type_name) {
                        if !expected.eq_ignore_ascii_case(actual) {
                            return Err(ReferenceError {
                                message: fill_placeholders(
                                    &self.locale.reference_error_type_mismatch,
                                    &[&key, expected, &inner.raw, actual],
                                ),
                            });
                        }
                    }
                    let mut chain = resolved.chain;
                    chain.insert(0, key);
                    Ok(ResolvedReference {
                        value: resolved.value,
                        type_name: own_type.or(resolved.type_name),
                        target: field,
                        chain,
                    })
                }
                None => Ok(ResolvedReference {
                    value: raw_value,
                    type_name: own_type,
                    target: field.clone(),
                    chain: vec![key],
                }),
            }
        })();

        stack.pop();
        result
    }
}

fn field_completion(
    field: &FieldDefinition,
    block_path: &str,
    replace_range: Range,
    resolved: Option<&ResolvedReference>,
    locale: &Locale,
) -> CompletionItem {
    let declared = split_typed(&field.raw_value);
    let (type_name, value) = match resolved {
        Some(resolved) => (resolved.type_name.clone(), resolved.value.clone()),
        None => declared,
    };

    let detail = match &type_name {
        Some(kind) if !value.is_empty() => format!("{} = {}", kind, value),
        Some(kind) => kind.clone(),
        None if !value.is_empty() => value.clone(),
        None => locale.reference_untyped.clone(),
    };

    let mut markdown = locale
        .reference_field_title
        .replacen("{}", block_path, 1)
        .replacen("{}", &field.name, 1);
    markdown.push_str("\n\n");
    markdown.push_str(&format!(
        "{}\n",
        locale.reference_field_type_line.replacen(
            "{}",
            type_name.as_deref().unwrap_or(&locale.reference_untyped),
            1
        )
    ));
    markdown.push_str(&format!(
        "{}\n",
        locale.reference_field_value_line.replacen(
            "{}",
            if value.is_empty() {
                &locale.reference_empty
            } else {
                &value
            },
            1
        )
    ));
    markdown.push_str(&format!(
        "{}\n",
        locale.reference_field_declared_line.replacen(
            "{}",
            &(offset_to_position(&field.text, field.node.text_range().start()).line + 1)
                .to_string(),
            1
        )
    ));

    CompletionItem {
        label: field.name.clone(),
        kind: Some(CompletionItemKind::FIELD),
        detail: Some(detail),
        documentation: Some(Documentation::MarkupContent(MarkupContent {
            kind: MarkupKind::Markdown,
            value: markdown,
        })),
        text_edit: Some(CompletionTextEdit::Edit(TextEdit {
            range: replace_range,
            new_text: field.name.clone(),
        })),
        ..Default::default()
    }
}

pub fn declaration_location(field: &FieldDefinition) -> Location {
    let range = field
        .node
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::FieldName)
        .last()
        .map(|token| token.text_range())
        .unwrap_or_else(|| field.node.text_range());

    Location {
        uri: field.uri.clone(),
        range: Range {
            start: offset_to_position(&field.text, range.start()),
            end: offset_to_position(&field.text, range.end()),
        },
    }
}

pub fn reference_at(cst: &SyntaxNode, text: &str, position: Position) -> Option<ReferenceHit> {
    let offset = position_to_byte(text, position)?;
    let line_start = text[..offset].rfind('\n').map_or(0, |idx| idx + 1);
    let line_end = text[offset..]
        .find('\n')
        .map_or(text.len(), |idx| offset + idx);
    let line = &text[line_start..line_end];

    let mut best: Option<ReferenceHit> = None;
    for (index, ch) in line.char_indices() {
        if ch != '*' {
            continue;
        }

        let start = line_start + index;
        let mut end = start + ch.len_utf8();
        for next in text[end..line_end].chars() {
            if is_reference_ident_char(next) || next == '.' {
                end += next.len_utf8();
            } else {
                break;
            }
        }

        if offset < start || offset > end {
            continue;
        }

        let raw = &text[start..end];
        let Some(parsed) = parse_reference(raw) else {
            continue;
        };

        if !start_is_reference_token(cst, start) {
            continue;
        }

        best = Some(ReferenceHit {
            parsed,
            range: Range {
                start: offset_to_position(text, text_size(start)),
                end: offset_to_position(text, text_size(end)),
            },
        });
    }

    best
}

pub fn parse_reference(raw: &str) -> Option<ParsedReference> {
    let raw = raw.trim();
    let body = raw.strip_prefix('*')?;
    if body.is_empty() || body.chars().any(|c| c.is_whitespace()) {
        return None;
    }

    let segments: Vec<&str> = body.split('.').collect();
    if segments.len() < 2 || !segments.iter().all(|segment| is_reference_ident(segment)) {
        return None;
    }

    Some(ParsedReference {
        raw: raw.to_string(),
        block_path: segments[..segments.len() - 1].join("."),
        field: segments.last().unwrap().to_string(),
    })
}

struct CompletionContext {
    star_offset: usize,
    replace_start: usize,
    cursor_offset: usize,
    prefix: String,
    block_path: Option<String>,
}

fn completion_context(text: &str, position: Position) -> Option<CompletionContext> {
    let cursor_offset = position_to_byte(text, position)?;
    let line_start = text[..cursor_offset].rfind('\n').map_or(0, |idx| idx + 1);
    let line = &text[line_start..cursor_offset];
    let star_index = line.rfind('*')?;
    let star_offset = line_start + star_index;
    let body = &text[star_offset + 1..cursor_offset];

    if !body.chars().all(|c| is_reference_ident_char(c) || c == '.') {
        return None;
    }

    if body.contains("..") {
        return None;
    }

    if body.is_empty() {
        return Some(CompletionContext {
            star_offset,
            replace_start: star_offset + 1,
            cursor_offset,
            prefix: String::new(),
            block_path: None,
        });
    }

    if body.ends_with('.') {
        let block_path = &body[..body.len() - 1];
        if block_path.is_empty()
            || !block_path
                .split('.')
                .all(|segment| is_reference_ident(segment))
        {
            return None;
        }
        return Some(CompletionContext {
            star_offset,
            replace_start: cursor_offset,
            cursor_offset,
            prefix: String::new(),
            block_path: Some(block_path.to_string()),
        });
    }

    let Some(dot_index) = body.rfind('.') else {
        return Some(CompletionContext {
            star_offset,
            replace_start: star_offset + 1,
            cursor_offset,
            prefix: body.to_string(),
            block_path: None,
        });
    };

    let block_path = &body[..dot_index];
    let prefix = &body[dot_index + 1..];
    if block_path.is_empty()
        || !block_path
            .split('.')
            .all(|segment| is_reference_ident(segment))
        || !is_reference_ident(prefix)
    {
        return None;
    }

    Some(CompletionContext {
        star_offset,
        replace_start: cursor_offset - prefix.len(),
        cursor_offset,
        prefix: prefix.to_string(),
        block_path: Some(block_path.to_string()),
    })
}

fn is_code_position(cst: &SyntaxNode, offset: usize) -> bool {
    let token = cst
        .token_at_offset(text_size(offset))
        .right_biased()
        .or_else(|| cst.token_at_offset(text_size(offset)).left_biased());

    match token {
        Some(token) => !matches!(token.kind(), YtlKind::Comment | YtlKind::Whitespace),
        None => true,
    }
}

fn start_is_reference_token(cst: &SyntaxNode, offset: usize) -> bool {
    let at = cst.token_at_offset(text_size(offset));
    let token = at
        .clone()
        .right_biased()
        .filter(|token| {
            let range = token.text_range();
            range.start() <= text_size(offset) && text_size(offset) < range.end()
        })
        .or_else(|| at.left_biased());

    matches!(
        token.map(|token| token.kind()),
        Some(YtlKind::Reference | YtlKind::FieldValue)
    )
}

fn find_direct_field(block: &BlockDefinition, name: &str) -> Option<FieldDefinition> {
    block
        .node
        .children()
        .filter_map(|node| field_definition(&node, &block.uri, &block.text))
        .find(|field| field.name == name)
}

fn field_definition(node: &SyntaxNode, uri: &Uri, text: &Arc<String>) -> Option<FieldDefinition> {
    if !matches!(node.kind(), YtlKind::Field | YtlKind::ConstKeyword) {
        return None;
    }

    let name = node
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::FieldName)
        .last()
        .map(|token| token.text().trim().to_string())?;

    if name.is_empty() || name == "Const" {
        return None;
    }

    let raw_value = node
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| matches!(token.kind(), YtlKind::FieldValue | YtlKind::Reference))
        .map(|token| token.text().trim().to_string())
        .collect::<Vec<_>>()
        .join(" ");

    Some(FieldDefinition {
        node: node.clone(),
        name,
        raw_value,
        uri: uri.clone(),
        text: text.clone(),
    })
}

fn split_typed(value: &str) -> (Option<String>, String) {
    let trimmed = value.trim();
    if let Some((_, right)) = trimmed.split_once('>') {
        let right = right.trim();
        let mut parts = right.splitn(2, char::is_whitespace);
        let type_name = parts.next().unwrap_or("").trim();
        let value = parts.next().unwrap_or("").trim();
        (
            if type_name.is_empty() {
                None
            } else {
                Some(type_name.to_string())
            },
            value.to_string(),
        )
    } else {
        (None, trimmed.to_string())
    }
}

pub(crate) fn referenced_paths(cst: &SyntaxNode) -> Vec<String> {
    let mut paths = Vec::new();
    for field in cst
        .descendants()
        .filter(|node| node.kind() == YtlKind::Field)
    {
        let name = field
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .find(|token| token.kind() == YtlKind::FieldName)
            .map(|token| token.text().trim().to_string())
            .unwrap_or_default();

        if name != "Include" {
            continue;
        }

        let values = field
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .filter(|token| token.kind() == YtlKind::FieldValue)
            .map(|token| token.text().trim().to_string())
            .collect::<Vec<_>>()
            .join("");

        for part in values.split(',') {
            let part = part.trim().trim_matches('"');
            let path = part.strip_prefix("ytl://").unwrap_or(part);
            if !path.is_empty() {
                paths.push(path.to_string());
            }
        }
    }
    paths
}

fn direct_block_names(block: &SyntaxNode) -> Vec<String> {
    block
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::BlockName)
        .map(|token| token.text().trim().to_string())
        .filter(|name| !name.is_empty())
        .collect()
}

fn first_block_name(block: &SyntaxNode) -> Option<String> {
    direct_block_names(block).into_iter().next()
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{}.{}", parent, name)
    }
}

fn is_reference_ident(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
}

fn is_reference_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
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

fn text_size(offset: usize) -> rowan::TextSize {
    rowan::TextSize::from(offset as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ytl_core::cst_parser::parse_to_cst;
    use ytl_core::lexer::tokenize;
    use ytl_core::locales::load_locale;

    fn parse(text: &str) -> SyntaxNode {
        SyntaxNode::new_root(parse_to_cst(&tokenize(text)))
    }

    fn uri() -> Uri {
        "file:///ytl-lsp/tests/references.ytl".parse().unwrap()
    }

    #[test]
    fn parses_flat_and_nested_references() {
        let flat = parse_reference("*MasterServer.ip").unwrap();
        assert_eq!(flat.block_path, "MasterServer");
        assert_eq!(flat.field, "ip");

        let nested = parse_reference("*Zone.Node.ip").unwrap();
        assert_eq!(nested.block_path, "Zone.Node");
        assert_eq!(nested.field, "ip");

        assert!(parse_reference("*MasterServer").is_none());
        assert!(parse_reference("*Zone..ip").is_none());
        assert!(parse_reference("* Zone.ip").is_none());
    }

    #[test]
    fn resolves_chain_and_inherits_type() {
        let text = "A:\n    ip > IPv4 93.184.216.34\n\nB:\n    ip *A.ip\n\nClient:\n    connect_ip *B.ip\n";
        let cst = parse(text);
        let index = ReferenceIndex::build(&cst, text, &uri(), None, &load_locale("en"));
        let parsed = parse_reference("*B.ip").unwrap();
        let resolved = index.resolve(&parsed).unwrap();

        assert_eq!(resolved.value, "93.184.216.34");
        assert_eq!(resolved.type_name.as_deref(), Some("IPv4"));
        assert_eq!(resolved.chain, vec!["B.ip", "A.ip"]);
        assert_eq!(resolved.target.name, "ip");
    }

    #[test]
    fn completion_lists_top_level_blocks_and_members() {
        let text = "MasterServer:\n    ip > IPv4 93.184.216.34\n    port > Port 25565\n\nClient:\n    connect_ip *\n";
        let cst = parse(text);
        let index = ReferenceIndex::build(&cst, text, &uri(), None, &load_locale("en"));

        let top = index.reference_completions(
            &cst,
            text,
            Position {
                line: 5,
                character: 16,
            },
        );
        let labels: Vec<_> = top.iter().map(|item| item.label.as_str()).collect();
        assert!(labels.contains(&"MasterServer"));
        assert!(labels.contains(&"Client"));

        let member_text = "MasterServer:\n    ip > IPv4 93.184.216.34\n    port > Port 25565\n\nClient:\n    connect_ip *MasterServer.\n";
        let member_cst = parse(member_text);
        let member_index =
            ReferenceIndex::build(&member_cst, member_text, &uri(), None, &load_locale("en"));
        let members = member_index.reference_completions(
            &member_cst,
            member_text,
            Position {
                line: 5,
                character: 32,
            },
        );
        let ip = members.iter().find(|item| item.label == "ip").unwrap();
        assert_eq!(ip.detail.as_deref(), Some("IPv4 = 93.184.216.34"));
        assert!(members.iter().any(|item| item.label == "port"));
    }

    #[test]
    fn finds_reference_and_declaration() {
        let text = "MasterServer:\n    ip > IPv4 93.184.216.34\n\nClient:\n    connect_ip *MasterServer.ip\n";
        let cst = parse(text);
        let index = ReferenceIndex::build(&cst, text, &uri(), None, &load_locale("en"));
        let hit = index
            .reference_at(
                &cst,
                text,
                Position {
                    line: 4,
                    character: 20,
                },
            )
            .unwrap();

        assert_eq!(hit.parsed.raw, "*MasterServer.ip");
        let resolved = index.resolve(&hit.parsed).unwrap();
        let location = declaration_location(&resolved.target);
        assert_eq!(location.uri, uri());
        assert_eq!(location.range.start.line, 1);
    }

    #[test]
    fn indexes_include_blocks() {
        let unique = format!(
            "ytl-lsp-references-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();

        let main_path = dir.join("main.ytl");
        let include_path = dir.join("base.ytl");

        std::fs::write(
            &include_path,
            "IncludedBlock:\n    ip > IPv4 93.184.216.34\n",
        )
        .unwrap();
        let text = "Include \"base.ytl\"\n\nClient:\n    connect_ip *\n";
        std::fs::write(&main_path, text).unwrap();

        let cst = parse(text);
        let main_uri = Uri::from_file_path(&main_path).unwrap();
        let index = ReferenceIndex::build(&cst, text, &main_uri, Some(&dir), &load_locale("en"));
        let labels: Vec<_> = index
            .reference_completions(
                &cst,
                text,
                Position {
                    line: 3,
                    character: 16,
                },
            )
            .into_iter()
            .map(|item| item.label)
            .collect();

        assert!(labels.contains(&"IncludedBlock".to_string()));

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
