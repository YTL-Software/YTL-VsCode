use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use rowan::{GreenNode, TextRange};
use serde::Serialize;
use tower_lsp_server::ls_types::{DiagnosticSeverity, Position, Uri};
use ytl_core::cst_parser;
use ytl_core::cst_validator::{self, offset_to_position};
use ytl_core::lexer;
use ytl_core::locales::Locale;
use ytl_core::syntax::{SyntaxNode, YtlKind};
use ytl_core::templates::{self, TemplateCallInfo, TemplateInfo};
use ytl_core::utils::resolve_path;

const STRICT_FIELD_TYPES: &[&str] = &[
    "ipv4.port",
    "ipv6.port",
    "cidr.port",
    "ipv4",
    "ipv6",
    "cidr",
    "port",
    "mac",
    "uuid",
    "url",
    "email",
    "regex",
    "range",
    "path",
];

#[derive(Clone)]
pub struct OpenDocument {
    pub path: PathBuf,
    pub text: String,
    pub cst: GreenNode,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphMessage {
    pub severity: String,
    pub message: String,
    pub line: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphFile {
    pub id: String,
    pub label: String,
    pub path: String,
    pub missing: bool,
    pub errors: usize,
    pub warnings: usize,
    pub messages: Vec<GraphMessage>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphNode {
    pub id: String,
    pub file_id: String,
    pub file_path: String,
    pub line: u32,
    pub name: String,
    pub kind: String,
    pub types: Vec<String>,
    pub errors: usize,
    pub warnings: usize,
    pub messages: Vec<GraphMessage>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphEdge {
    pub id: String,
    pub kind: String,
    pub sources: Vec<String>,
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectGraph {
    pub files: Vec<GraphFile>,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub errors: usize,
    pub warnings: usize,
}

struct ParsedFile {
    path: PathBuf,
    graph_index: usize,
    text: String,
    cst: SyntaxNode,
}

#[derive(Clone)]
struct NodeRange {
    idx: usize,
    start: usize,
    end: usize,
}

struct BlockRef {
    file_index: usize,
    node: SyntaxNode,
    node_indices: Vec<usize>,
}

struct TemplateRef {
    file_index: usize,
    node: SyntaxNode,
    node_index: usize,
}

pub fn collect_project_graph(
    entry: &Path,
    root_path: Option<&Path>,
    locale: &Locale,
    open_documents: &[OpenDocument],
) -> ProjectGraph {
    let entry_path = if entry.is_absolute() {
        entry.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(entry)
    };

    let open_map: HashMap<String, OpenDocument> = open_documents
        .iter()
        .map(|doc| (path_key(&doc.path), doc.clone()))
        .collect();

    let mut visited = HashSet::new();
    let mut files = Vec::new();
    let mut parsed_files = Vec::new();

    visit_file(
        &entry_path,
        root_path,
        &open_map,
        &mut visited,
        &mut files,
        &mut parsed_files,
    );

    let mut nodes: Vec<GraphNode> = Vec::new();
    let mut edges: Vec<GraphEdge> = Vec::new();
    let mut seen_edges: HashSet<(String, String, String)> = HashSet::new();
    let mut used_node_ids: HashSet<String> = HashSet::new();

    let mut node_ranges: Vec<Vec<NodeRange>> = vec![Vec::new(); parsed_files.len()];
    let mut block_paths: HashMap<String, usize> = HashMap::new();
    let mut block_names: HashMap<String, usize> = HashMap::new();
    let mut template_names: HashMap<String, usize> = HashMap::new();
    let mut block_refs: Vec<BlockRef> = Vec::new();
    let mut template_refs: Vec<TemplateRef> = Vec::new();
    let mut calls_by_file: Vec<Vec<TemplateCallInfo>> = Vec::with_capacity(parsed_files.len());

    for (file_index, parsed) in parsed_files.iter().enumerate() {
        let file = &files[parsed.graph_index];
        let file_id = file.id.clone();
        let path_text = parsed.path.to_string_lossy().into_owned();
        let all_infos: Vec<TemplateInfo> = templates::collect_templates(&parsed.cst)
            .into_values()
            .flatten()
            .collect();

        calls_by_file.push(templates::find_calls(&parsed.cst));

        for decl in parsed
            .cst
            .descendants()
            .filter(|node| node.kind() == YtlKind::TemplateDecl)
        {
            let Some(name_token) = decl
                .children_with_tokens()
                .filter_map(|element| element.into_token())
                .find(|token| token.kind() == YtlKind::TemplateName)
            else {
                continue;
            };
            let name = name_token.text().trim().to_string();
            if name.is_empty() {
                continue;
            }

            let info = all_infos.iter().find(|info| info.node == decl);
            let mut types = Vec::new();
            if let Some(info) = info {
                for ty in info.param_types.iter().flatten() {
                    add_type(&mut types, ty);
                }
            } else {
                for token in decl
                    .descendants_with_tokens()
                    .filter_map(|element| element.into_token())
                    .filter(|token| token.kind() == YtlKind::TemplateParamType)
                {
                    add_type(&mut types, token.text());
                }
            }
            for field in decl.children().filter(|node| node.kind() == YtlKind::Field) {
                add_field_types(&field, &mut types);
            }

            let range = decl.text_range();
            let line = offset_to_position(&parsed.text, range.start()).line;
            let node_index = push_node(
                &mut nodes,
                &mut used_node_ids,
                &mut node_ranges[file_index],
                NodeSpec {
                    name: &name,
                    kind: "template",
                    file_id: &file_id,
                    file_path: &path_text,
                    path_text: &parsed.path,
                    line,
                    types,
                    range,
                },
            );
            template_names.entry(name).or_insert(node_index);
            template_refs.push(TemplateRef {
                file_index,
                node: decl.clone(),
                node_index,
            });
        }

        for block in parsed
            .cst
            .descendants()
            .filter(|node| node.kind() == YtlKind::Block)
        {
            if block
                .ancestors()
                .any(|ancestor| ancestor.kind() == YtlKind::TemplateDecl)
            {
                continue;
            }
            let names = direct_block_names(&block);
            if names.is_empty() {
                continue;
            }

            let parent_path = enclosing_block_path(&block);
            let mut types = Vec::new();
            for field in block
                .children()
                .filter(|node| node.kind() == YtlKind::Field)
            {
                add_field_types(&field, &mut types);
            }

            let range = block.text_range();
            let line = offset_to_position(&parsed.text, range.start()).line;
            let mut node_indices = Vec::new();
            let mut seen_names = HashSet::new();
            for name in names {
                if !seen_names.insert(name.clone()) {
                    continue;
                }
                let node_index = push_node(
                    &mut nodes,
                    &mut used_node_ids,
                    &mut node_ranges[file_index],
                    NodeSpec {
                        name: &name,
                        kind: "block",
                        file_id: &file_id,
                        file_path: &path_text,
                        path_text: &parsed.path,
                        line,
                        types: types.clone(),
                        range,
                    },
                );
                let full_path = if parent_path.is_empty() {
                    name.clone()
                } else {
                    format!("{}.{}", parent_path, name)
                };
                block_paths.entry(full_path).or_insert(node_index);
                block_names.entry(name).or_insert(node_index);
                node_indices.push(node_index);
            }
            block_refs.push(BlockRef {
                file_index,
                node: block,
                node_indices,
            });
        }
    }

    for (file_index, parsed) in parsed_files.iter().enumerate() {
        let line_for =
            |range: TextRange| -> u32 { offset_to_position(&parsed.text, range.start()).line };

        for call in &calls_by_file[file_index] {
            if call
                .block_node
                .ancestors()
                .any(|ancestor| ancestor.kind() == YtlKind::TemplateDecl)
            {
                continue;
            }
            let Some(block_ref) = block_refs
                .iter()
                .find(|item| item.file_index == file_index && item.node == call.block_node)
            else {
                continue;
            };
            let Some(&target) = template_names.get(&call.template_name) else {
                continue;
            };
            for &source in &block_ref.node_indices {
                push_edge(
                    &mut edges,
                    &mut seen_edges,
                    &nodes,
                    "call",
                    source,
                    target,
                    line_for(call.call_node.text_range()),
                );
            }
        }

        for block_ref in block_refs
            .iter()
            .filter(|item| item.file_index == file_index)
        {
            let block = &block_ref.node;

            if let Some(parents_node) = block
                .children()
                .find(|child| child.kind() == YtlKind::BlockParents)
            {
                for parent_name in ytl_core::symbols::get_parents(&parents_node) {
                    if let Some(target) = lookup_block(&parent_name, &block_paths, &block_names) {
                        for &source in &block_ref.node_indices {
                            push_edge(
                                &mut edges,
                                &mut seen_edges,
                                &nodes,
                                "inherits",
                                source,
                                target,
                                line_for(parents_node.text_range()),
                            );
                        }
                    }
                }
            }

            let mut reference_paths = Vec::new();
            for child in block
                .children()
                .filter(|node| matches!(node.kind(), YtlKind::Field | YtlKind::ConstKeyword))
            {
                collect_references(&child, &mut reference_paths);
            }
            for (path, range) in reference_paths {
                if let Some(target) = lookup_block(&path, &block_paths, &block_names) {
                    for &source in &block_ref.node_indices {
                        push_edge(
                            &mut edges,
                            &mut seen_edges,
                            &nodes,
                            "ref",
                            source,
                            target,
                            line_for(range),
                        );
                    }
                }
            }
        }
    }

    for template_ref in &template_refs {
        let parsed = &parsed_files[template_ref.file_index];
        let mut reference_paths = Vec::new();
        collect_references(&template_ref.node, &mut reference_paths);
        for (path, range) in reference_paths {
            if let Some(target) = lookup_block(&path, &block_paths, &block_names) {
                push_edge(
                    &mut edges,
                    &mut seen_edges,
                    &nodes,
                    "ref",
                    template_ref.node_index,
                    target,
                    offset_to_position(&parsed.text, range.start()).line,
                );
            }
        }
    }

    let mut total_errors = 0usize;
    let mut total_warnings = 0usize;

    for (file_index, parsed) in parsed_files.iter().enumerate() {
        let uri =
            Uri::from_file_path(&parsed.path).unwrap_or_else(|| "file:///unknown".parse().unwrap());
        let diagnostics =
            cst_validator::validate(&parsed.cst, &parsed.text, &uri, root_path, locale);

        for diagnostic in diagnostics {
            let severity = match diagnostic.severity {
                Some(DiagnosticSeverity::ERROR) => "error",
                Some(DiagnosticSeverity::WARNING) => "warning",
                Some(DiagnosticSeverity::INFORMATION) => "info",
                Some(DiagnosticSeverity::HINT) => "hint",
                _ => "error",
            };
            let is_error = severity == "error";
            let is_warning = severity == "warning";
            if is_error {
                total_errors += 1;
            } else if is_warning {
                total_warnings += 1;
            }

            let message = GraphMessage {
                severity: severity.to_string(),
                message: diagnostic.message.trim().to_string(),
                line: diagnostic.range.start.line + 1,
            };
            let target_node =
                position_to_offset(&parsed.text, diagnostic.range.start).and_then(|offset| {
                    let mut best: Option<(usize, usize)> = None;
                    for candidate in &node_ranges[file_index] {
                        if offset >= candidate.start && offset <= candidate.end {
                            let span = candidate.end - candidate.start;
                            if best.map_or(true, |(best_span, _)| span < best_span) {
                                best = Some((span, candidate.idx));
                            }
                        }
                    }
                    best.map(|(_, idx)| idx)
                });

            if let Some(node_index) = target_node {
                let node = &mut nodes[node_index];
                if is_error {
                    node.errors += 1;
                } else if is_warning {
                    node.warnings += 1;
                }
                node.messages.push(message);
            } else {
                let file = &mut files[parsed.graph_index];
                if is_error {
                    file.errors += 1;
                } else if is_warning {
                    file.warnings += 1;
                }
                file.messages.push(message);
            }
        }
    }

    ProjectGraph {
        files,
        nodes,
        edges,
        errors: total_errors,
        warnings: total_warnings,
    }
}

struct NodeSpec<'a> {
    name: &'a str,
    kind: &'a str,
    file_id: &'a str,
    file_path: &'a str,
    path_text: &'a Path,
    line: u32,
    types: Vec<String>,
    range: TextRange,
}

fn push_node(
    nodes: &mut Vec<GraphNode>,
    used_node_ids: &mut HashSet<String>,
    node_ranges: &mut Vec<NodeRange>,
    spec: NodeSpec<'_>,
) -> usize {
    let path_string = spec.path_text.to_string_lossy();
    let base_id = format!("node:{}:{}:{}", path_string, spec.name, spec.line);
    let mut id = base_id.clone();
    let mut suffix = 2usize;
    while !used_node_ids.insert(id.clone()) {
        id = format!("{}:{}", base_id, suffix);
        suffix += 1;
    }
    let idx = nodes.len();
    nodes.push(GraphNode {
        id,
        file_id: spec.file_id.to_string(),
        file_path: spec.file_path.to_string(),
        line: spec.line,
        name: spec.name.to_string(),
        kind: spec.kind.to_string(),
        types: spec.types,
        errors: 0,
        warnings: 0,
        messages: Vec::new(),
    });
    node_ranges.push(NodeRange {
        idx,
        start: usize::from(spec.range.start()),
        end: usize::from(spec.range.end()),
    });
    idx
}

fn push_edge(
    edges: &mut Vec<GraphEdge>,
    seen_edges: &mut HashSet<(String, String, String)>,
    nodes: &[GraphNode],
    kind: &str,
    source: usize,
    target: usize,
    _line: u32,
) {
    if source == target {
        return;
    }
    let source_id = nodes[source].id.clone();
    let target_id = nodes[target].id.clone();
    let key = (kind.to_string(), source_id.clone(), target_id.clone());
    if !seen_edges.insert(key) {
        return;
    }
    edges.push(GraphEdge {
        id: format!("{}:{}:{}", kind, source_id, target_id),
        kind: kind.to_string(),
        sources: vec![source_id],
        targets: vec![target_id],
    });
}

fn visit_file(
    path: &Path,
    root_path: Option<&Path>,
    open_map: &HashMap<String, OpenDocument>,
    visited: &mut HashSet<String>,
    files: &mut Vec<GraphFile>,
    parsed_files: &mut Vec<ParsedFile>,
) {
    let key = path_key(path);
    if !visited.insert(key.clone()) {
        return;
    }

    let loaded = if let Some(doc) = open_map.get(&key) {
        let cst = SyntaxNode::new_root(doc.cst.clone());
        Some((doc.text.clone(), cst))
    } else {
        fs::read_to_string(path).ok().map(|text| {
            let tokens = lexer::tokenize(&text);
            let cst = SyntaxNode::new_root(cst_parser::parse_to_cst(&tokens));
            (text, cst)
        })
    };

    let path_text = path.to_string_lossy().into_owned();
    let file_id = format!("file:{}", path_text);
    let Some((text, cst)) = loaded else {
        files.push(GraphFile {
            id: file_id,
            label: file_label(path),
            path: path_text,
            missing: true,
            errors: 0,
            warnings: 0,
            messages: Vec::new(),
        });
        return;
    };

    let graph_index = files.len();
    files.push(GraphFile {
        id: file_id,
        label: file_label(path),
        path: path_text,
        missing: false,
        errors: 0,
        warnings: 0,
        messages: Vec::new(),
    });
    parsed_files.push(ParsedFile {
        path: path.to_path_buf(),
        graph_index,
        text,
        cst: cst.clone(),
    });

    let file_dir = path.parent().unwrap_or(Path::new("."));
    for rel_path in referenced_paths(&cst) {
        let target_path = resolve_path(&rel_path, file_dir, root_path);
        visit_file(
            &target_path,
            root_path,
            open_map,
            visited,
            files,
            parsed_files,
        );
    }
}

fn referenced_paths(cst: &SyntaxNode) -> Vec<String> {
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
            let rel_path = part.strip_prefix("ytl://").unwrap_or(part);
            if !rel_path.is_empty() {
                paths.push(rel_path.to_string());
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

fn enclosing_block_path(block: &SyntaxNode) -> String {
    let mut names = Vec::new();
    let mut current = block.parent();
    while let Some(ancestor) = current {
        if ancestor.kind() == YtlKind::Block {
            if let Some(name) = direct_block_names(&ancestor).into_iter().next() {
                names.push(name);
            }
        }
        current = ancestor.parent();
    }
    names.reverse();
    names.join(".")
}

fn lookup_block(
    path: &str,
    block_paths: &HashMap<String, usize>,
    block_names: &HashMap<String, usize>,
) -> Option<usize> {
    if let Some(&idx) = block_paths.get(path) {
        return Some(idx);
    }
    if let Some(&idx) = block_names.get(path) {
        return Some(idx);
    }
    path.rsplit('.')
        .next()
        .and_then(|last| block_names.get(last).copied())
}

fn collect_references(node: &SyntaxNode, out: &mut Vec<(String, TextRange)>) {
    for token in node
        .descendants_with_tokens()
        .filter_map(|element| element.into_token())
    {
        match token.kind() {
            YtlKind::Reference => {
                if let Some(path) = reference_block_path(token.text()) {
                    out.push((path, token.text_range()));
                }
            }
            YtlKind::FieldValue => {
                let text = token.text();
                for (start, end) in reference_spans(text) {
                    if let Some(path) = reference_block_path(&text[start..end]) {
                        let absolute_start =
                            token.text_range().start() + rowan::TextSize::from(start as u32);
                        let absolute_end =
                            absolute_start + rowan::TextSize::from((end - start) as u32);
                        out.push((path, TextRange::new(absolute_start, absolute_end)));
                    }
                }
            }
            _ => {}
        }
    }
}

fn reference_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut chars = text.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch != '*' {
            continue;
        }
        let start = idx;
        let mut end = idx + ch.len_utf8();
        while let Some(&(next_idx, next_ch)) = chars.peek() {
            if next_ch.is_alphanumeric() || matches!(next_ch, '_' | '-' | '.') {
                end = next_idx + next_ch.len_utf8();
                chars.next();
            } else {
                break;
            }
        }
        if end > start + 1 {
            spans.push((start, end));
        }
    }
    spans
}

fn reference_block_path(raw: &str) -> Option<String> {
    let body = raw.trim().strip_prefix('*')?;
    if body.is_empty() || body.chars().any(char::is_whitespace) {
        return None;
    }
    let segments: Vec<&str> = body.split('.').collect();
    if segments.len() < 2
        || !segments.iter().all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
        })
    {
        return None;
    }
    Some(segments[..segments.len() - 1].join("."))
}

fn add_type(types: &mut Vec<String>, raw: &str) {
    let type_name = raw.trim().to_ascii_lowercase();
    if !type_name.is_empty() && !types.iter().any(|item| item == &type_name) {
        types.push(type_name);
    }
}

fn add_field_types(field: &SyntaxNode, types: &mut Vec<String>) {
    let mut raw = String::new();
    for token in field
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| matches!(token.kind(), YtlKind::FieldValue | YtlKind::Reference))
    {
        raw.push_str(token.text());
    }
    let mut rest = raw.as_str();
    while let Some((_, after)) = rest.split_once('>') {
        let candidate = after
            .trim_start()
            .split(|c: char| {
                c.is_whitespace() || matches!(c, ',' | ']' | ')' | '}' | '[' | '(' | '{')
            })
            .next()
            .unwrap_or("");
        if STRICT_FIELD_TYPES
            .iter()
            .any(|known| known.eq_ignore_ascii_case(candidate))
        {
            add_type(types, candidate);
        }
        rest = after;
    }
}

fn path_key(path: &Path) -> String {
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let text = resolved.to_string_lossy();
    if cfg!(windows) {
        text.replace('/', "\\").to_lowercase()
    } else {
        text.into_owned()
    }
}

fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn position_to_offset(text: &str, position: Position) -> Option<usize> {
    let mut line_start = 0usize;
    let mut line = 0u32;
    while line < position.line {
        let rel = text[line_start..].find('\n')?;
        line_start += rel + 1;
        line += 1;
    }
    let line_end = text[line_start..]
        .find('\n')
        .map_or(text.len(), |idx| line_start + idx);
    let line_text = &text[line_start..line_end];
    let line_text = line_text.strip_suffix('\r').unwrap_or(line_text);
    let mut utf16 = 0u32;
    for (idx, ch) in line_text.char_indices() {
        if utf16 >= position.character {
            return Some(line_start + idx);
        }
        utf16 += ch.len_utf16() as u32;
    }
    Some(line_start + line_text.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ytl_core::locales::load_locale;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ytl-project-graph-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn builds_graph_from_cst_with_includes_and_missing_files() {
        let dir = temp_dir("basic");
        fs::write(dir.join("base.ytl"), "Base:\n    ip > ipv4 10.0.0.1\n").unwrap();
        fs::write(
            dir.join("main.ytl"),
            "Include \"base.ytl\"\nInclude \"missing.ytl\"\n\nTemplate Maker(name > string):\n    title name\n\nClient: Maker(\"ok\")\n    ref *Base.ip\n",
        )
        .unwrap();

        let graph =
            collect_project_graph(&dir.join("main.ytl"), Some(&dir), &load_locale("en"), &[]);

        assert!(
            graph
                .files
                .iter()
                .any(|f| f.label == "base.ytl" && !f.missing)
        );
        assert!(
            graph
                .files
                .iter()
                .any(|f| f.label == "missing.ytl" && f.missing)
        );
        assert!(graph.nodes.iter().any(|n| n.name == "Maker"
            && n.kind == "template"
            && n.types.contains(&"string".to_string())));
        assert!(
            graph
                .nodes
                .iter()
                .any(|n| n.name == "Client" && n.kind == "block")
        );
        assert!(
            graph
                .nodes
                .iter()
                .any(|n| n.name == "Base" && n.types.contains(&"ipv4".to_string()))
        );
        assert!(graph.edges.iter().any(|e| e.kind == "call"));
        assert!(graph.edges.iter().any(|e| e.kind == "ref"));

        fs::remove_dir_all(&dir).unwrap();
    }
}
