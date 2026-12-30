use crate::cst_parser::parse_to_cst;
use crate::cst_validator::validate;
use crate::lexer::tokenize;
use crate::locales::Locale;
use crate::syntax::{SyntaxNode, YtlKind};
use crate::utils::resolve_path;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use tower_lsp_server::ls_types::{Diagnostic, DiagnosticSeverity, NumberOrString, Uri};

const MAX_DEPENDENCY_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliFindingSeverity {
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliSecurityFinding {
    pub path: PathBuf,
    pub line: u32,
    pub column: u32,
    pub severity: CliFindingSeverity,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct CompileSecurityReport {
    pub blocking: Vec<CliSecurityFinding>,
}

pub fn validate_compile_security(
    input: &Path,
    check_security: bool,
    locale: &Locale,
) -> CompileSecurityReport {
    let mut report = CompileSecurityReport::default();
    let mut visited = HashSet::new();
    let entry_path = absolutize(input);
    visit_file(
        &entry_path,
        input,
        0,
        check_security,
        locale,
        &mut visited,
        &mut report,
    );
    report
}

fn visit_file(
    path: &Path,
    display_path: &Path,
    depth: usize,
    check_security: bool,
    locale: &Locale,
    visited: &mut HashSet<PathBuf>,
    report: &mut CompileSecurityReport,
) {
    if depth > MAX_DEPENDENCY_DEPTH {
        return;
    }
    let visited_key = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(visited_key) {
        return;
    }
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let tokens = tokenize(&text);
    let cst = SyntaxNode::new_root(parse_to_cst(&tokens));

    if check_security
        && let Some(uri) = file_uri(path)
    {
        let diagnostics = validate(&cst, &text, &uri, None, locale);
        for diagnostic in diagnostics {
            if is_security_diagnostic(&diagnostic) {
                report
                    .blocking
                    .push(finding_from_diagnostic(display_path, &diagnostic));
            }
        }
    }

    let current_dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    for dependency in collect_dependency_paths(&cst) {
        let target_path = resolve_path(&dependency, &current_dir, None);
        visit_file(
            &target_path,
            &target_path,
            depth + 1,
            check_security,
            locale,
            visited,
            report,
        );
    }
}

fn absolutize(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

fn file_uri(path: &Path) -> Option<Uri> {
    Uri::from_file_path(path).or_else(|| Uri::from_file_path(absolutize(path)))
}

fn is_security_diagnostic(diagnostic: &Diagnostic) -> bool {
    let is_security_severity = matches!(
        diagnostic.severity,
        Some(DiagnosticSeverity::WARNING) | Some(DiagnosticSeverity::INFORMATION)
    );
    let is_security_code = matches!(
        &diagnostic.code,
        Some(NumberOrString::String(code)) if code.starts_with("security")
    );
    is_security_severity && is_security_code
}

fn finding_from_diagnostic(display_path: &Path, diagnostic: &Diagnostic) -> CliSecurityFinding {
    CliSecurityFinding {
        path: display_path.to_path_buf(),
        line: diagnostic.range.start.line + 1,
        column: diagnostic.range.start.character + 1,
        severity: if diagnostic.severity == Some(DiagnosticSeverity::INFORMATION) {
            CliFindingSeverity::Info
        } else {
            CliFindingSeverity::Warning
        },
        message: diagnostic.message.clone(),
    }
}

fn collect_dependency_paths(cst: &SyntaxNode) -> Vec<String> {
    let mut paths = Vec::new();
    for node in cst.descendants() {
        if !matches!(node.kind(), YtlKind::Field | YtlKind::ConstKeyword) {
            continue;
        }
        let Some(name) = field_name(&node) else {
            continue;
        };
        if name != "Include" {
            continue;
        }
        let raw = field_value_text(&node);
        for part in raw.split(',') {
            let path_text = strip_quotes(part.trim());
            let rel_path = path_text.strip_prefix("ytl://").unwrap_or(path_text);
            if rel_path.is_empty() {
                continue;
            }
            paths.push(rel_path.to_string());
        }
    }
    paths
}

fn field_name(node: &SyntaxNode) -> Option<String> {
    node.children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::FieldName)
        .last()
        .map(|token| token.text().trim().to_string())
        .filter(|name| !name.is_empty())
}

fn field_value_text(node: &SyntaxNode) -> String {
    let mut value = String::new();
    let mut seen_name = false;
    for token in node
        .children_with_tokens()
        .filter_map(|element| element.into_token())
    {
        match token.kind() {
            YtlKind::FieldName => seen_name = true,
            YtlKind::FieldValue | YtlKind::Reference if seen_name => value.push_str(token.text()),
            _ => {}
        }
    }
    value
}

fn strip_quotes(value: &str) -> &str {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}
