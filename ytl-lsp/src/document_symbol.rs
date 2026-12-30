use std::collections::{HashMap, HashSet};

use rowan::{SyntaxToken, TextRange, TextSize};
use tower_lsp_server::ls_types::{DocumentSymbol, Position, Range, SymbolKind};
use ytl_core::cst_validator::offset_to_position;
use ytl_core::syntax::{SyntaxNode, YtlKind, YtlLanguage};

pub fn build_document_symbols(cst: &SyntaxNode, text: &str) -> Vec<DocumentSymbol> {
    let top_level = collect_children(cst, text);
    group_top_level(top_level)
}

fn collect_children(node: &SyntaxNode, text: &str) -> Vec<DocumentSymbol> {
    node.children()
        .filter_map(|child| symbol_for_node(&child, text))
        .collect()
}

fn symbol_for_node(node: &SyntaxNode, text: &str) -> Option<DocumentSymbol> {
    match node.kind() {
        YtlKind::Realm => realm_symbol(node, text),
        YtlKind::TemplateDecl => template_symbol(node, text),
        YtlKind::Block => block_symbol(node, text),
        YtlKind::Field => field_symbol(node, text),
        YtlKind::ConstKeyword => const_symbol(node, text),
        _ => None,
    }
}

fn group_top_level(symbols: Vec<DocumentSymbol>) -> Vec<DocumentSymbol> {
    let mut templates = Vec::new();
    let mut realms = Vec::new();
    let mut objects = Vec::new();
    let mut constants = Vec::new();
    let mut fields = Vec::new();

    for symbol in symbols {
        match symbol.kind {
            SymbolKind::STRUCT => templates.push(symbol),
            SymbolKind::NAMESPACE => realms.push(symbol),
            SymbolKind::ENUM_MEMBER => objects.push(symbol),
            SymbolKind::CONSTANT => constants.push(symbol),
            SymbolKind::PROPERTY => fields.push(symbol),
            _ => {}
        }
    }

    let objects = group_objects(objects);

    let mut groups = Vec::new();
    push_group(&mut groups, "Templates", SymbolKind::CLASS, templates);
    push_group(&mut groups, "Realms", SymbolKind::MODULE, realms);
    push_group(&mut groups, "Objects", SymbolKind::ENUM, objects);
    push_group(&mut groups, "Const", SymbolKind::CONSTANT, constants);
    push_group(&mut groups, "Fields", SymbolKind::FIELD, fields);
    groups
}

fn group_objects(symbols: Vec<DocumentSymbol>) -> Vec<DocumentSymbol> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for symbol in &symbols {
        if let Some(template) = &symbol.detail {
            *counts.entry(template.clone()).or_insert(0) += 1;
        }
    }

    let mut buckets: HashMap<String, Vec<DocumentSymbol>> = HashMap::new();
    let mut order = Vec::with_capacity(symbols.len());
    for symbol in symbols {
        if let Some(template) = symbol.detail.clone() {
            if counts.get(&template).copied().unwrap_or(0) >= 2 {
                buckets.entry(template.clone()).or_default().push(symbol);
                order.push(Err(template));
                continue;
            }
        }
        order.push(Ok(symbol));
    }

    let mut emitted = HashSet::new();
    let mut grouped = Vec::new();
    for item in order {
        match item {
            Ok(symbol) => grouped.push(symbol),
            Err(template) => {
                if !emitted.insert(template.clone()) {
                    continue;
                }
                let Some(children) = buckets.remove(&template) else {
                    continue;
                };
                let range = group_range(&children);
                let selection_range = children[0].range;
                grouped.push(make_symbol(
                    template,
                    None,
                    SymbolKind::STRUCT,
                    range,
                    selection_range,
                    children,
                ));
            }
        }
    }

    grouped
}

fn push_group(
    groups: &mut Vec<DocumentSymbol>,
    name: &str,
    kind: SymbolKind,
    children: Vec<DocumentSymbol>,
) {
    if children.is_empty() {
        return;
    }

    let range = group_range(&children);
    let selection_range = children[0].range;

    groups.push(make_symbol(
        name.to_string(),
        None,
        kind,
        range,
        selection_range,
        children,
    ));
}

fn group_range(children: &[DocumentSymbol]) -> Range {
    let mut min_start = children[0].range.start;
    let mut max_end = children[0].range.end;

    for child in children.iter().skip(1) {
        if position_lt(child.range.start, min_start) {
            min_start = child.range.start;
        }
        if position_gt(child.range.end, max_end) {
            max_end = child.range.end;
        }
    }

    Range {
        start: min_start,
        end: max_end,
    }
}

fn realm_symbol(node: &SyntaxNode, text: &str) -> Option<DocumentSymbol> {
    let names = tokens_of_kind(node, YtlKind::BlockName);
    let keyword = names.first()?;
    let name_text = names
        .iter()
        .skip(1)
        .map(|token| token.text().trim())
        .filter(|part| !part.is_empty() && *part != "Realm")
        .collect::<Vec<_>>()
        .join(" ");
    let name = if name_text.is_empty() {
        "Realm".to_string()
    } else {
        format!("Realm {name_text}")
    };

    let range = node_range(node, text);
    let start = safe_position(text, keyword.text_range().start());
    let end = names
        .last()
        .map(|token| safe_position(text, token.text_range().end()))
        .unwrap_or(start);

    Some(make_symbol(
        name,
        None,
        SymbolKind::NAMESPACE,
        range,
        Range { start, end },
        collect_children(node, text),
    ))
}

fn template_symbol(node: &SyntaxNode, text: &str) -> Option<DocumentSymbol> {
    let name_token = tokens_of_kind(node, YtlKind::TemplateName)
        .into_iter()
        .next()?;
    let name = format!("Template {}", name_token.text().trim());
    let detail = Some(template_params_detail(node));
    let range = node_range(node, text);

    let start = tokens_of_kind(node, YtlKind::TemplateKeyword)
        .first()
        .map(|token| safe_position(text, token.text_range().start()))
        .unwrap_or_else(|| safe_position(text, name_token.text_range().start()));
    let end = safe_position(text, name_token.text_range().end());

    Some(make_symbol(
        name,
        detail,
        SymbolKind::STRUCT,
        range,
        Range { start, end },
        collect_children(node, text),
    ))
}

fn block_symbol(node: &SyntaxNode, text: &str) -> Option<DocumentSymbol> {
    let name_token = tokens_of_kind(node, YtlKind::BlockName)
        .into_iter()
        .next()?;
    let name = name_token.text().trim().to_string();
    if name.is_empty() {
        return None;
    }

    let detail = block_template_name(node);
    let range = node_range(node, text);
    let selection = token_range(&name_token, text);

    Some(make_symbol(
        name,
        detail,
        SymbolKind::ENUM_MEMBER,
        range,
        selection,
        collect_children(node, text),
    ))
}

fn block_template_name(node: &SyntaxNode) -> Option<String> {
    node.children()
        .find(|child| child.kind() == YtlKind::TemplateCall)
        .and_then(|call| {
            tokens_of_kind(&call, YtlKind::TemplateCallName)
                .into_iter()
                .next()
        })
        .map(|token| token.text().trim().to_string())
        .filter(|name| !name.is_empty())
}

fn field_symbol(node: &SyntaxNode, text: &str) -> Option<DocumentSymbol> {
    let name_token = tokens_of_kind(node, YtlKind::FieldName)
        .into_iter()
        .next()?;
    let name = name_token.text().trim().to_string();
    if name.is_empty() || name == "Include" {
        return None;
    }

    let range = node_range(node, text);
    let selection = token_range(&name_token, text);
    Some(make_symbol(
        name,
        field_type(node),
        SymbolKind::PROPERTY,
        range,
        selection,
        Vec::new(),
    ))
}

fn const_symbol(node: &SyntaxNode, text: &str) -> Option<DocumentSymbol> {
    let names = tokens_of_kind(node, YtlKind::FieldName);
    let name_token = names
        .iter()
        .find(|token| token.text().trim() != "Const")
        .or_else(|| names.first())?;
    let name = name_token.text().trim().to_string();
    if name.is_empty() {
        return None;
    }

    let detail = const_detail(node);
    let range = node_range(node, text);
    let selection = token_range(name_token, text);

    Some(make_symbol(
        name,
        detail,
        SymbolKind::CONSTANT,
        range,
        selection,
        Vec::new(),
    ))
}

fn template_params_detail(node: &SyntaxNode) -> String {
    let Some(params_node) = node
        .children()
        .find(|child| child.kind() == YtlKind::TemplateParams)
    else {
        return "()".to_string();
    };

    let mut params = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_type: Option<String> = None;

    for token in direct_tokens(&params_node) {
        match token.kind() {
            YtlKind::TemplateParam => {
                if let Some(name) = current_name.take() {
                    params.push(format_param(&name, current_type.take()));
                }
                current_name = Some(token.text().trim().to_string());
                current_type = None;
            }
            YtlKind::TemplateParamType => {
                current_type = Some(token.text().trim().to_string());
            }
            YtlKind::Comma => {
                if let Some(name) = current_name.take() {
                    params.push(format_param(&name, current_type.take()));
                }
                current_type = None;
            }
            _ => {}
        }
    }

    if let Some(name) = current_name.take() {
        params.push(format_param(&name, current_type.take()));
    }

    format!("({})", params.join(", "))
}

fn format_param(name: &str, type_name: Option<String>) -> String {
    match type_name {
        Some(type_name) if !type_name.is_empty() => format!("{name} > {type_name}"),
        _ => name.to_string(),
    }
}

fn field_type(node: &SyntaxNode) -> Option<String> {
    let mut value = String::new();
    for token in tokens_of_kind(node, YtlKind::FieldValue) {
        let raw = token.text();
        if raw.starts_with('"') {
            continue;
        }
        value.push_str(raw);
    }

    let after_arrow = value.split_once('>')?.1.trim_start();
    let type_name = after_arrow
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, '[' | ']' | ',' | ';'))
        .collect::<String>();

    if type_name.is_empty() {
        None
    } else {
        Some(type_name)
    }
}

fn const_detail(node: &SyntaxNode) -> Option<String> {
    if let Some(type_name) = field_type(node) {
        return Some(type_name);
    }

    let value = tokens_of_kind(node, YtlKind::FieldValue)
        .iter()
        .map(|token| token.text())
        .collect::<String>()
        .trim()
        .to_string();

    if value.is_empty() || value.starts_with('"') {
        None
    } else {
        Some(value)
    }
}

fn direct_tokens(node: &SyntaxNode) -> Vec<SyntaxToken<YtlLanguage>> {
    node.children_with_tokens()
        .filter_map(|element| element.into_token())
        .collect()
}

fn tokens_of_kind(node: &SyntaxNode, kind: YtlKind) -> Vec<SyntaxToken<YtlLanguage>> {
    direct_tokens(node)
        .into_iter()
        .filter(|token| token.kind() == kind)
        .collect()
}

fn node_range(node: &SyntaxNode, text: &str) -> Range {
    text_range_to_range(text, node.text_range())
}

fn token_range(token: &SyntaxToken<YtlLanguage>, text: &str) -> Range {
    text_range_to_range(text, token.text_range())
}

fn text_range_to_range(text: &str, range: TextRange) -> Range {
    Range {
        start: safe_position(text, range.start()),
        end: safe_position(text, range.end()),
    }
}

fn safe_position(text: &str, offset: TextSize) -> Position {
    let mut byte_offset = (u32::from(offset) as usize).min(text.len());
    while byte_offset > 0 && !text.is_char_boundary(byte_offset) {
        byte_offset -= 1;
    }
    offset_to_position(text, TextSize::from(byte_offset as u32))
}

#[allow(deprecated)]
fn make_symbol(
    name: String,
    detail: Option<String>,
    kind: SymbolKind,
    range: Range,
    selection: Range,
    children: Vec<DocumentSymbol>,
) -> DocumentSymbol {
    DocumentSymbol {
        name,
        detail,
        kind,
        tags: None,
        deprecated: None,
        range,
        selection_range: clamp_range(selection, range),
        children: if children.is_empty() {
            None
        } else {
            Some(children)
        },
    }
}

fn clamp_range(selection: Range, range: Range) -> Range {
    let start = clamp_position(selection.start, range);
    let end = clamp_position(selection.end, range);

    if position_le(start, end) {
        Range { start, end }
    } else {
        Range {
            start: range.start,
            end: range.start,
        }
    }
}

fn clamp_position(position: Position, range: Range) -> Position {
    if position_lt(position, range.start) {
        range.start
    } else if position_gt(position, range.end) {
        range.end
    } else {
        position
    }
}

fn position_lt(left: Position, right: Position) -> bool {
    (left.line, left.character) < (right.line, right.character)
}

fn position_gt(left: Position, right: Position) -> bool {
    (left.line, left.character) > (right.line, right.character)
}

fn position_le(left: Position, right: Position) -> bool {
    !position_gt(left, right)
}
