use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde_json::Value;
use tower_lsp_server::ls_types::{CodeLens, Command, Location, Position, Range, Uri};
use ytl_core::cst_validator::offset_to_position;
use ytl_core::syntax::{SyntaxNode, YtlKind};
use ytl_core::templates::{self, TemplateCallInfo, TemplateInfo};
use ytl_core::utils::{read_ytl_file, resolve_path};

use crate::hover::position_to_offset;
use crate::references::referenced_paths;

const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone)]
pub struct ProjectDocument {
    pub uri: Uri,
    pub text: String,
    pub cst: SyntaxNode,
}

pub fn get_code_lenses(
    current_cst: &SyntaxNode,
    current_text: &str,
    current_uri: &Uri,
    open_documents: &[ProjectDocument],
    root_path: Option<&Path>,
    language: &str,
) -> Vec<CodeLens> {
    let declarations = top_level_templates(current_cst);
    if declarations.is_empty() {
        return Vec::new();
    }

    let documents = collect_project_documents(
        current_cst,
        current_text,
        current_uri,
        open_documents,
        root_path,
    );

    declarations
        .into_iter()
        .map(|declaration| {
            let locations = collect_template_locations(&documents, &declaration);
            let range = location_from_range(current_uri, current_text, declaration.range).range;
            let command = Command {
                title: reference_title(locations.len(), language),
                command: "editor.action.showReferences".to_string(),
                arguments: Some(vec![
                    Value::String(current_uri.as_str().to_string()),
                    serde_json::to_value(range.start).unwrap_or(Value::Null),
                    serde_json::to_value(&locations).unwrap_or_else(|_| Value::Array(Vec::new())),
                ]),
            };
            CodeLens {
                range,
                command: Some(command),
                data: None,
            }
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TemplateDeclaration {
    pub name: String,
    pub range: rowan::TextRange,
    pub arity: usize,
    pub param_types: Vec<Option<String>>,
}

impl TemplateDeclaration {
    fn from_info(info: &TemplateInfo) -> Self {
        Self {
            name: info.name.clone(),
            range: info.name_range,
            arity: info.params.len(),
            param_types: info.param_types.clone(),
        }
    }

    fn fallback(name: String, range: rowan::TextRange, arity: usize) -> Self {
        Self {
            name,
            range,
            arity,
            param_types: Vec::new(),
        }
    }
}

pub(crate) struct TemplateSymbolAt {
    pub name: String,
    pub range: rowan::TextRange,
    pub arity: usize,
    pub declaration: Option<TemplateDeclaration>,
}

pub(crate) fn template_symbol_at(cst: &SyntaxNode, position: Position) -> Option<TemplateSymbolAt> {
    let offset = position_to_offset(cst, position)?;
    if let Some(declaration) = top_level_templates(cst)
        .into_iter()
        .find(|declaration| range_contains_offset(declaration.range, offset))
    {
        return Some(TemplateSymbolAt {
            name: declaration.name.clone(),
            range: declaration.range,
            arity: declaration.arity,
            declaration: Some(declaration),
        });
    }

    let templates = templates::collect_templates(cst);
    templates::find_calls(cst)
        .into_iter()
        .find(|call| range_contains_offset(call.call_name_range, offset))
        .map(|call| {
            let declaration = resolve_call_declaration(&templates, &call);
            TemplateSymbolAt {
                name: call.template_name.clone(),
                range: call.call_name_range,
                arity: call.args.len(),
                declaration,
            }
        })
}

pub fn template_references_at(
    current_cst: &SyntaxNode,
    current_text: &str,
    current_uri: &Uri,
    position: Position,
    open_documents: &[ProjectDocument],
    root_path: Option<&Path>,
    include_declaration: bool,
) -> Option<Vec<Location>> {
    let symbol = template_symbol_at(current_cst, position)?;
    let documents = collect_project_documents(
        current_cst,
        current_text,
        current_uri,
        open_documents,
        root_path,
    );
    let target = symbol.declaration.clone().unwrap_or_else(|| {
        TemplateDeclaration::fallback(symbol.name.clone(), symbol.range, symbol.arity)
    });
    let mut locations = if include_declaration {
        collect_template_occurrences(&documents, &target, Some(current_uri))
    } else {
        collect_template_locations(&documents, &target)
    };
    sort_and_dedup_locations(&mut locations);
    Some(locations)
}

pub(crate) fn collect_template_occurrences(
    documents: &[ProjectDocument],
    target: &TemplateDeclaration,
    target_uri: Option<&Uri>,
) -> Vec<Location> {
    let mut locations = collect_template_locations(documents, target);
    if let Some(target_uri) = target_uri {
        for document in documents
            .iter()
            .filter(|document| &document.uri == target_uri)
        {
            for declaration in top_level_templates(&document.cst) {
                if declaration == *target {
                    locations.push(location_from_range(
                        &document.uri,
                        &document.text,
                        declaration.range,
                    ));
                }
            }
        }
    }
    sort_and_dedup_locations(&mut locations);
    locations
}

pub fn reference_title(count: usize, language: &str) -> String {
    if language.eq_ignore_ascii_case("ru") {
        match count {
            0 => "0 ссылок".to_string(),
            1 => "1 ссылка".to_string(),
            value => format!("{} ссылок", value),
        }
    } else {
        match count {
            0 => "0 references".to_string(),
            1 => "1 reference".to_string(),
            value => format!("{} references", value),
        }
    }
}

pub(crate) fn collect_project_documents(
    current_cst: &SyntaxNode,
    current_text: &str,
    current_uri: &Uri,
    open_documents: &[ProjectDocument],
    root_path: Option<&Path>,
) -> Vec<ProjectDocument> {
    let mut documents = Vec::new();
    let mut depths = Vec::new();
    let mut seen = HashSet::new();

    let current = ProjectDocument {
        uri: current_uri.clone(),
        text: current_text.to_string(),
        cst: current_cst.clone(),
    };
    let sources = std::iter::once(current).chain(open_documents.iter().cloned());

    for document in sources {
        let key = document_key(&document.uri);
        if seen.insert(key) {
            documents.push(document);
            depths.push(0usize);
        }
    }

    let mut index = 0usize;
    while index < documents.len() {
        let depth = depths[index];
        let document_uri = documents[index].uri.clone();
        let referenced = referenced_paths(&documents[index].cst);
        index += 1;

        if depth >= MAX_DEPTH {
            continue;
        }

        let file_dir = document_uri
            .to_file_path()
            .and_then(|path| path.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));

        for relative in referenced {
            let target_path = resolve_path(&relative, &file_dir, root_path);
            let canonical = target_path
                .canonicalize()
                .unwrap_or_else(|_| target_path.clone());
            let key = path_key(&canonical);
            if !seen.insert(key) {
                continue;
            }

            if let Some((text, cst)) = read_ytl_file(&target_path) {
                let uri = Uri::from_file_path(&target_path)
                    .unwrap_or_else(|| "file:///unknown".parse().unwrap());
                documents.push(ProjectDocument { uri, text, cst });
                depths.push(depth + 1);
            }
        }
    }

    documents
}

fn top_level_templates(cst: &SyntaxNode) -> Vec<TemplateDeclaration> {
    let all_templates = templates::collect_templates(cst);
    let mut declarations = Vec::new();
    for declaration in cst
        .children()
        .filter(|node| node.kind() == YtlKind::TemplateDecl)
    {
        let Some(name_token) = declaration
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
        let info = all_templates.get(&name).and_then(|items| {
            items
                .iter()
                .find(|info| info.name_range == name_token.text_range())
        });
        let template = info.map(TemplateDeclaration::from_info).unwrap_or_else(|| {
            TemplateDeclaration::fallback(
                name,
                name_token.text_range(),
                template_param_count(&declaration),
            )
        });
        declarations.push(template);
    }
    declarations.sort_by_key(|declaration| (declaration.range.start(), declaration.range.end()));
    declarations
}

fn template_param_count(declaration: &SyntaxNode) -> usize {
    declaration
        .children()
        .find(|child| child.kind() == YtlKind::TemplateParams)
        .map(|params| {
            params
                .children_with_tokens()
                .filter_map(|element| element.into_token())
                .filter(|token| token.kind() == YtlKind::TemplateParam)
                .count()
        })
        .unwrap_or(0)
}

fn resolve_call_declaration(
    templates: &std::collections::HashMap<String, Vec<TemplateInfo>>,
    call: &TemplateCallInfo,
) -> Option<TemplateDeclaration> {
    if let Ok(info) = templates::select_template(&call.template_name, &call.args, templates) {
        return Some(TemplateDeclaration::from_info(info));
    }

    let candidates = templates.get(&call.template_name)?;
    let arity_matches = candidates
        .iter()
        .filter(|template| template.params.len() == call.args.len())
        .collect::<Vec<_>>();
    if arity_matches.len() == 1 {
        Some(TemplateDeclaration::from_info(arity_matches[0]))
    } else {
        None
    }
}

fn declaration_matches_call(
    target: &TemplateDeclaration,
    selected: Option<TemplateDeclaration>,
    call: &TemplateCallInfo,
) -> bool {
    match selected {
        Some(declaration) => {
            declaration.name == target.name
                && declaration.arity == target.arity
                && (target.param_types.is_empty() || declaration.param_types == target.param_types)
        }
        None => call.template_name == target.name && call.args.len() == target.arity,
    }
}

fn collect_template_locations(
    documents: &[ProjectDocument],
    target: &TemplateDeclaration,
) -> Vec<Location> {
    let mut locations = Vec::new();
    for document in documents {
        let templates = templates::collect_templates(&document.cst);
        for call in templates::find_calls(&document.cst) {
            if call.template_name != target.name {
                continue;
            }
            let selected = resolve_call_declaration(&templates, &call);
            if declaration_matches_call(target, selected, &call) {
                locations.push(location_from_range(
                    &document.uri,
                    &document.text,
                    call.call_name_range,
                ));
            }
        }
    }
    sort_and_dedup_locations(&mut locations);
    locations
}

fn location_from_range(uri: &Uri, text: &str, text_range: rowan::TextRange) -> Location {
    Location {
        uri: uri.clone(),
        range: Range {
            start: offset_to_position(text, text_range.start()),
            end: offset_to_position(text, text_range.end()),
        },
    }
}

fn sort_and_dedup_locations(locations: &mut Vec<Location>) {
    locations.sort_by(|a, b| {
        (
            a.uri.as_str(),
            a.range.start.line,
            a.range.start.character,
            a.range.end.line,
            a.range.end.character,
        )
            .cmp(&(
                b.uri.as_str(),
                b.range.start.line,
                b.range.start.character,
                b.range.end.line,
                b.range.end.character,
            ))
    });
    locations.dedup();
}

fn range_contains_offset(range: rowan::TextRange, offset: rowan::TextSize) -> bool {
    range.start() <= offset && offset <= range.end()
}

fn document_key(uri: &Uri) -> String {
    if let Some(path) = uri.to_file_path() {
        let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        return path_key(&canonical);
    }
    format!("uri:{}", uri.as_str())
}

fn path_key(path: &Path) -> String {
    let mut key = path.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        key = key.to_ascii_lowercase();
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use ytl_core::cst_parser::parse_to_cst;
    use ytl_core::lexer::tokenize;

    fn parse(text: &str) -> SyntaxNode {
        SyntaxNode::new_root(parse_to_cst(&tokenize(text)))
    }

    fn uri() -> Uri {
        "file:///ytl-lsp/tests/code_lens.ytl".parse().unwrap()
    }

    fn command_args(lens: &CodeLens) -> &Vec<Value> {
        lens.command
            .as_ref()
            .and_then(|command| command.arguments.as_ref())
            .unwrap()
    }

    #[test]
    fn counts_real_template_calls_only() {
        let text = concat!(
            "Template c(ip > string):\n",
            "    ip ip\n",
            "\n",
            "Template sd(flag > bool):\n",
            "    c ip\n",
            "\n",
            "Cvs: c(\"127.0.0.1\")\n",
        );
        let cst = parse(text);
        let lenses = get_code_lenses(&cst, text, &uri(), &[], None, "en");
        assert_eq!(lenses.len(), 2);

        let c_lens = lenses
            .iter()
            .find(|lens| lens.range.start.line == 0)
            .expect("c declaration lens");
        let sd_lens = lenses
            .iter()
            .find(|lens| lens.range.start.line == 3)
            .expect("sd declaration lens");

        assert_eq!(c_lens.range.start.character, "Template ".len() as u32);
        assert_eq!(c_lens.command.as_ref().unwrap().title, "1 reference");
        assert_eq!(sd_lens.command.as_ref().unwrap().title, "0 references");

        let args = command_args(c_lens);
        assert_eq!(args.len(), 3);
        assert_eq!(args[0], Value::String(uri().as_str().to_string()));
        assert_eq!(args[1]["line"], Value::from(0));
        assert_eq!(args[1]["character"], Value::from("Template ".len() as u32));
        let locations = args[2].as_array().expect("locations array");
        assert_eq!(locations.len(), 1);
        assert_eq!(
            locations[0]["uri"],
            Value::String(uri().as_str().to_string())
        );
        assert_eq!(locations[0]["range"]["start"]["line"], Value::from(6));
        assert_eq!(
            locations[0]["range"]["start"]["character"],
            Value::from("Cvs: ".len() as u32)
        );
    }

    #[test]
    fn uses_localized_titles() {
        assert_eq!(reference_title(0, "ru"), "0 ссылок");
        assert_eq!(reference_title(1, "ru"), "1 ссылка");
        assert_eq!(reference_title(3, "ru"), "3 ссылок");
        assert_eq!(reference_title(0, "en"), "0 references");
        assert_eq!(reference_title(1, "en"), "1 reference");
        assert_eq!(reference_title(3, "en"), "3 references");
    }

    #[test]
    fn references_include_call_sites_and_optional_declaration() {
        let text = "Template c(ip > string):\n    ip ip\n\nCvs: c(\"127.0.0.1\")\n";
        let cst = parse(text);
        let position = Position {
            line: 0,
            character: "Template ".len() as u32,
        };

        let calls = template_references_at(&cst, text, &uri(), position, &[], None, false)
            .expect("template references");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].range.start.line, 3);

        let with_declaration =
            template_references_at(&cst, text, &uri(), position, &[], None, true)
                .expect("references with declaration");
        assert_eq!(with_declaration.len(), 2);
        assert!(
            with_declaration
                .iter()
                .any(|location| location.range.start.line == 0)
        );
    }

    #[test]
    fn collects_calls_from_included_documents() {
        let unique = format!(
            "ytl-lsp-code-lens-{}-{}",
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
        let main_text = concat!(
            "Include \"base.ytl\"\n",
            "\n",
            "Template c(ip > string):\n",
            "    ip ip\n",
            "\n",
            "Client:\n",
            "    port 1\n",
        );
        std::fs::write(&include_path, "BaseCall: c(\"127.0.0.1\")\n").unwrap();
        std::fs::write(&main_path, main_text).unwrap();

        let cst = parse(main_text);
        let main_uri = Uri::from_file_path(&main_path).unwrap();
        let lenses = get_code_lenses(&cst, main_text, &main_uri, &[], Some(&dir), "en");
        assert_eq!(lenses.len(), 1);
        assert_eq!(lenses[0].command.as_ref().unwrap().title, "1 reference");
        let locations = command_args(&lenses[0])[2]
            .as_array()
            .expect("locations array");
        assert_eq!(locations.len(), 1);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn overloads_count_only_calls_that_resolve_to_each_declaration() {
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
        let lenses = get_code_lenses(&cst, text, &uri(), &[], None, "en");
        assert_eq!(lenses.len(), 2);

        let three_param_lens = lenses
            .iter()
            .find(|lens| lens.range.start.line == 0)
            .expect("three-parameter declaration lens");
        let one_param_lens = lenses
            .iter()
            .find(|lens| lens.range.start.line == 5)
            .expect("one-parameter declaration lens");
        assert_eq!(
            three_param_lens.command.as_ref().unwrap().title,
            "1 reference"
        );
        assert_eq!(
            one_param_lens.command.as_ref().unwrap().title,
            "1 reference"
        );

        let three_param_locations = command_args(three_param_lens)[2]
            .as_array()
            .expect("three-parameter locations");
        assert_eq!(three_param_locations.len(), 1);
        assert_eq!(three_param_locations[0]["range"]["start"]["line"], 8);
        let one_param_locations = command_args(one_param_lens)[2]
            .as_array()
            .expect("one-parameter locations");
        assert_eq!(one_param_locations.len(), 1);
        assert_eq!(one_param_locations[0]["range"]["start"]["line"], 9);
    }
}
