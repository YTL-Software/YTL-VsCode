use crate::syntax::{SyntaxNode, YtlKind};
use crate::utils::{read_ytl_file, resolve_path};
use rowan::TextRange;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const MAX_TEMPLATE_DEPTH: usize = 64;
const MAX_INCLUDE_TEMPLATE_DEPTH: usize = 32;
const UNTYPED_TYPE_LABEL: &str = "untyped";

/// Base and network types accepted in template parameter lists (`param > type`).
pub const TEMPLATE_TYPES: &[(&str, &str)] = &[
    ("string", "\"text\""),
    ("int", "42"),
    ("float", "3.14"),
    ("bool", "@true"),
    ("range", "1~10"),
    ("percentage", "12%"),
    ("vec2", "(1, 2)"),
    ("vec3", "(1, 2, 3)"),
    ("ipv4", "1.1.1.1"),
    ("ipv4.port", "1.1.1.1:27015"),
    ("ipv6", "2001:db8::1"),
    ("ipv6.port", "[2001:db8::1]:27015"),
    ("cidr", "192.168.1.0/24"),
    ("cidr.port", "192.168.1.0/24:27015"),
    ("mac", "00:11:22:33:44:55"),
    ("uuid", "550e8400-e29b-41d4-a716-446655440000"),
    ("port", "8080"),
    ("email", "user@example.com"),
    ("url", "https://example.com/path"),
    ("regex", "y'^[a-z]+$'"),
];

pub fn is_template_type(name: &str) -> bool {
    TEMPLATE_TYPES
        .iter()
        .any(|(type_name, _)| type_name.eq_ignore_ascii_case(name))
}

#[derive(Debug, Clone)]
pub struct TemplateInfo {
    pub name: String,
    pub params: Vec<String>,
    pub param_ranges: Vec<TextRange>,
    pub param_types: Vec<Option<String>>,
    pub param_type_ranges: Vec<Option<TextRange>>,
    pub name_range: TextRange,
    pub node: SyntaxNode,
}

impl TemplateInfo {
    pub fn param_type(&self, index: usize) -> Option<&str> {
        self.param_types.get(index).and_then(|ty| ty.as_deref())
    }

    pub fn param_label(&self, index: usize) -> String {
        match (self.params.get(index), self.param_type(index)) {
            (Some(name), Some(ty)) => format!("{name} > {ty}"),
            (Some(name), None) => name.clone(),
            (None, _) => String::new(),
        }
    }

    pub fn signature(&self) -> String {
        (0..self.params.len())
            .map(|index| self.param_label(index))
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn body_is_empty(&self) -> bool {
        !self.node.children().any(|child| {
            !matches!(
                child.kind(),
                YtlKind::TemplateKeyword
                    | YtlKind::TemplateName
                    | YtlKind::TemplateParams
                    | YtlKind::Whitespace
                    | YtlKind::Comment
            )
        })
    }

    pub fn param_range_with_type(&self, index: usize) -> Option<TextRange> {
        let name_range = self.param_ranges.get(index)?;
        let type_end = self
            .param_type_ranges
            .get(index)
            .and_then(|range| *range)
            .map_or(name_range.end(), |range| range.end());
        Some(TextRange::new(name_range.start(), type_end))
    }

    pub fn unused_param_indices(&self) -> Vec<usize> {
        if self.body_is_empty() {
            return Vec::new();
        }

        let mut used = HashSet::new();
        for child in self.node.children() {
            if matches!(
                child.kind(),
                YtlKind::TemplateKeyword | YtlKind::TemplateName | YtlKind::TemplateParams
            ) {
                continue;
            }

            for token in child
                .descendants_with_tokens()
                .filter_map(|element| element.into_token())
            {
                if matches!(
                    token.kind(),
                    YtlKind::Whitespace
                        | YtlKind::Comment
                        | YtlKind::FieldName
                        | YtlKind::BlockName
                ) {
                    continue;
                }
                let text = token.text();
                let mut ident = String::new();
                for ch in text.chars().chain(std::iter::once(' ')) {
                    if ch.is_alphanumeric() || ch == '_' {
                        ident.push(ch);
                    } else if !ident.is_empty() {
                        used.insert(std::mem::take(&mut ident));
                    }
                }
            }
        }

        self.params
            .iter()
            .enumerate()
            .filter(|(_, param)| {
                !param
                    .split('~')
                    .map(str::trim)
                    .any(|part| used.contains(part))
            })
            .map(|(index, _)| index)
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct TemplateCallInfo {
    pub block_name: String,
    pub block_name_range: TextRange,
    pub template_name: String,
    pub call_name_range: TextRange,
    pub args: Vec<String>,
    pub arg_ranges: Vec<TextRange>,
    pub block_node: SyntaxNode,
    pub call_node: SyntaxNode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateErrorKind {
    Unknown,
    Arity,
    Cycle,
    Depth,
    TypeMismatch,
    NoMatchingOverload,
}

#[derive(Debug, Clone)]
pub struct TemplateError {
    pub kind: TemplateErrorKind,
    pub template: String,
    pub expected: usize,
    pub actual: usize,
    pub chain: Vec<String>,
    pub available: Vec<String>,
    pub arg_index: Option<usize>,
    pub expected_type: Option<String>,
    pub actual_type: Option<String>,
}

impl TemplateError {
    pub fn unknown(template: &str, chain: Vec<String>) -> Self {
        Self {
            kind: TemplateErrorKind::Unknown,
            template: template.to_string(),
            expected: 0,
            actual: 0,
            chain,
            available: vec![],
            arg_index: None,
            expected_type: None,
            actual_type: None,
        }
    }

    pub fn arity(
        template: &str,
        expected: usize,
        actual: usize,
        chain: Vec<String>,
        available: Vec<String>,
    ) -> Self {
        Self {
            kind: TemplateErrorKind::Arity,
            template: template.to_string(),
            expected,
            actual,
            chain,
            available,
            arg_index: None,
            expected_type: None,
            actual_type: None,
        }
    }

    pub fn cycle(template: &str, chain: Vec<String>) -> Self {
        Self {
            kind: TemplateErrorKind::Cycle,
            template: template.to_string(),
            expected: 0,
            actual: 0,
            chain,
            available: vec![],
            arg_index: None,
            expected_type: None,
            actual_type: None,
        }
    }

    pub fn depth(template: &str, chain: Vec<String>) -> Self {
        Self {
            kind: TemplateErrorKind::Depth,
            template: template.to_string(),
            expected: MAX_TEMPLATE_DEPTH,
            actual: chain.len(),
            chain,
            available: vec![],
            arg_index: None,
            expected_type: None,
            actual_type: None,
        }
    }

    pub fn no_matching_overload(
        template: &str,
        expected: usize,
        actual: usize,
        chain: Vec<String>,
        available: Vec<String>,
    ) -> Self {
        Self {
            kind: TemplateErrorKind::NoMatchingOverload,
            template: template.to_string(),
            expected,
            actual,
            chain,
            available,
            arg_index: None,
            expected_type: None,
            actual_type: None,
        }
    }

    pub fn type_mismatch(
        template: &str,
        chain: Vec<String>,
        arg_index: usize,
        expected_type: &str,
        actual_type: &str,
    ) -> Self {
        Self {
            kind: TemplateErrorKind::TypeMismatch,
            template: template.to_string(),
            expected: 0,
            actual: 0,
            chain,
            available: vec![],
            arg_index: Some(arg_index),
            expected_type: Some(expected_type.to_string()),
            actual_type: Some(actual_type.to_string()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExpandedField {
    pub name: String,
    pub values: Vec<String>,
    pub value_text: String,
    pub source: SyntaxNode,
    pub inherited_type: Option<String>,
}

pub fn collect_templates(cst: &SyntaxNode) -> HashMap<String, Vec<TemplateInfo>> {
    let mut templates: HashMap<String, Vec<TemplateInfo>> = HashMap::new();

    for node in cst
        .descendants()
        .filter(|node| node.kind() == YtlKind::TemplateDecl)
    {
        let Some(name_token) = node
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

        let mut params = Vec::new();
        let mut param_ranges = Vec::new();
        let mut param_types = Vec::new();
        let mut param_type_ranges = Vec::new();
        let mut pending_type = false;

        if let Some(params_node) = node
            .children()
            .find(|child| child.kind() == YtlKind::TemplateParams)
        {
            for token in params_node
                .children_with_tokens()
                .filter_map(|element| element.into_token())
            {
                match token.kind() {
                    YtlKind::TemplateParam => {
                        params.push(token.text().trim().to_string());
                        param_ranges.push(token.text_range());
                        param_types.push(None);
                        param_type_ranges.push(None);
                        pending_type = false;
                    }
                    YtlKind::TemplateParamTypeMarker => {
                        pending_type = true;
                    }
                    YtlKind::TemplateParamType => {
                        if pending_type {
                            *param_types.last_mut().unwrap() =
                                Some(token.text().trim().to_string());
                            *param_type_ranges.last_mut().unwrap() = Some(token.text_range());
                            pending_type = false;
                        }
                    }
                    _ => {}
                }
            }

            templates
                .entry(name.clone())
                .or_default()
                .push(TemplateInfo {
                    name,
                    params,
                    param_ranges,
                    param_types,
                    param_type_ranges,
                    name_range: name_token.text_range(),
                    node: node.clone(),
                });
        }
    }

    templates
}

pub fn collect_templates_with_includes(
    cst: &SyntaxNode,
    file_dir: &Path,
    root_path: Option<&Path>,
) -> HashMap<String, Vec<TemplateInfo>> {
    let mut templates = collect_templates(cst);
    let mut visited = HashSet::new();
    collect_included_templates(
        cst,
        file_dir,
        root_path,
        0,
        &mut visited,
        &mut templates,
    );
    templates
}

fn collect_included_templates(
    cst: &SyntaxNode,
    file_dir: &Path,
    root_path: Option<&Path>,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    templates: &mut HashMap<String, Vec<TemplateInfo>>,
) {
    if depth >= MAX_INCLUDE_TEMPLATE_DEPTH {
        return;
    }

    for node in cst.descendants() {
        if node.kind() != YtlKind::Field {
            continue;
        }
        let name = node
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .find(|token| token.kind() == YtlKind::FieldName)
            .map(|token| token.text().trim().to_string())
            .unwrap_or_default();
        if name != "Include" {
            continue;
        }

        let combined_value = node
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .filter(|token| token.kind() == YtlKind::FieldValue)
            .map(|token| token.text().trim().to_string())
            .collect::<Vec<_>>()
            .concat();

        for part in combined_value.split(',') {
            let path_text = part.trim().trim_matches(|c| c == '"' || c == '\'');
            let rel_path = path_text.strip_prefix("ytl://").unwrap_or(path_text);
            if rel_path.is_empty() {
                continue;
            }
            let target_path = resolve_template_include_path(rel_path, file_dir, root_path);
            let normalized = target_path
                .canonicalize()
                .unwrap_or_else(|_| target_path.clone());
            if !visited.insert(normalized) {
                continue;
            }
            let Some((_text, included_cst)) = read_ytl_file(&target_path) else {
                continue;
            };

            for (name, mut infos) in collect_templates(&included_cst) {
                templates.entry(name).or_default().append(&mut infos);
            }

            let next_dir = target_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| file_dir.to_path_buf());
            collect_included_templates(
                &included_cst,
                &next_dir,
                root_path,
                depth + 1,
                visited,
                templates,
            );
        }
    }
}

fn resolve_template_include_path(
    rel_path: &str,
    file_dir: &Path,
    root_path: Option<&Path>,
) -> PathBuf {
    let local = resolve_path(rel_path, file_dir, None);
    if local.exists() || root_path.is_none() {
        return local;
    }
    resolve_path(rel_path, file_dir, root_path)
}

pub fn find_calls(cst: &SyntaxNode) -> Vec<TemplateCallInfo> {
    let mut calls = Vec::new();

    for block in cst
        .descendants()
        .filter(|node| node.kind() == YtlKind::Block)
    {
        let Some(call_node) = block
            .children()
            .find(|child| child.kind() == YtlKind::TemplateCall)
        else {
            continue;
        };

        let Some(call_name_token) = call_node
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .find(|token| token.kind() == YtlKind::TemplateCallName)
        else {
            continue;
        };

        let block_name_token = block
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .find(|token| token.kind() == YtlKind::BlockName);

        let (args, arg_ranges) = call_node
            .children()
            .find(|child| child.kind() == YtlKind::TemplateArgs)
            .map(|args_node| collect_args(&args_node))
            .unwrap_or_default();

        calls.push(TemplateCallInfo {
            block_name: block_name_token
                .as_ref()
                .map(|token| token.text().trim().to_string())
                .unwrap_or_default(),
            block_name_range: block_name_token
                .as_ref()
                .map(|token| token.text_range())
                .unwrap_or_else(|| block.text_range()),
            template_name: call_name_token.text().trim().to_string(),
            call_name_range: call_name_token.text_range(),
            args,
            arg_ranges,
            block_node: block.clone(),
            call_node,
        });
    }

    calls
}

fn collect_args(args_node: &SyntaxNode) -> (Vec<String>, Vec<TextRange>) {
    let mut args = Vec::new();
    let mut ranges = Vec::new();
    let mut current = String::new();
    let mut range_start: Option<rowan::TextSize> = None;
    let mut range_end: Option<rowan::TextSize> = None;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;

    let flush = |current: &mut String,
                 range_start: &mut Option<rowan::TextSize>,
                 range_end: &mut Option<rowan::TextSize>,
                 args: &mut Vec<String>,
                 ranges: &mut Vec<TextRange>| {
        let text = current.trim().to_string();
        if let (Some(start), Some(end)) = (*range_start, *range_end) {
            if !text.is_empty() {
                args.push(text);
                ranges.push(TextRange::new(start, end));
            }
        }
        current.clear();
        *range_start = None;
        *range_end = None;
    };

    for element in args_node.children_with_tokens() {
        let Some(token) = element.into_token() else {
            continue;
        };
        let nested = paren_depth > 0 || bracket_depth > 0 || brace_depth > 0;
        match token.kind() {
            YtlKind::Comma if !nested => {
                flush(
                    &mut current,
                    &mut range_start,
                    &mut range_end,
                    &mut args,
                    &mut ranges,
                );
            }
            YtlKind::Whitespace => {
                if nested && !current.is_empty() {
                    range_end = Some(token.text_range().end());
                    current.push_str(token.text());
                }
            }
            YtlKind::Comma | YtlKind::TemplateArg => {
                if range_start.is_none() {
                    range_start = Some(token.text_range().start());
                }
                range_end = Some(token.text_range().end());
                current.push_str(token.text());
                match token.text() {
                    "(" => paren_depth += 1,
                    ")" => paren_depth = paren_depth.saturating_sub(1),
                    "[" => bracket_depth += 1,
                    "]" => bracket_depth = bracket_depth.saturating_sub(1),
                    "{" => brace_depth += 1,
                    "}" => brace_depth = brace_depth.saturating_sub(1),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    flush(
        &mut current,
        &mut range_start,
        &mut range_end,
        &mut args,
        &mut ranges,
    );

    (args, ranges)
}

pub fn substitute(text: &str, params: &[String], args: &[String]) -> String {
    let mut mapping: HashMap<&str, &str> = HashMap::new();
    for (param, arg) in params.iter().zip(args.iter()) {
        mapping.insert(param.as_str(), arg.as_str());
        // A destructured range parameter `x~y` binds its parts to the
        // corresponding bounds of the argument, so `x` and `y` can be used
        // on their own inside the template body.
        if let Some((left, right)) = param.split_once('~') {
            if let Some((arg_left, arg_right)) = arg.split_once('~') {
                mapping.insert(left.trim(), arg_left.trim());
                mapping.insert(right.trim(), arg_right.trim());
            }
        }
    }

    let mut result = String::with_capacity(text.len());
    let mut ident = String::new();

    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            ident.push(ch);
        } else {
            if !ident.is_empty() {
                if let Some(value) = mapping.get(ident.as_str()) {
                    result.push_str(value);
                } else {
                    result.push_str(&ident);
                }
                ident.clear();
            }
            result.push(ch);
        }
    }

    if !ident.is_empty() {
        if let Some(value) = mapping.get(ident.as_str()) {
            result.push_str(value);
        } else {
            result.push_str(&ident);
        }
    }

    result
}

/// Checks whether `value` matches the declared parameter type `ty`.
/// `None` remains permissive only for error recovery; a missing type is
/// diagnosed separately by the validator.
pub fn type_matches(value: &str, ty: Option<&str>) -> bool {
    let ty = match ty {
        Some(t) => t,
        None => return true,
    };
    let t = ty.to_ascii_lowercase();
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    match t.as_str() {
        "string" => {
            (trimmed.starts_with('"') && trimmed.ends_with('"'))
                || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
        }
        "int" => {
            let digits = trimmed.trim_start_matches(['+', '-']);
            !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
        }
        "float" => trimmed
            .parse::<f64>()
            .is_ok_and(f64::is_finite),
        "bool" => is_bool_literal(trimmed),
        "range" => trimmed.split_once('~').is_some_and(|(start, end)| {
            start.trim().parse::<f64>().is_ok_and(f64::is_finite)
                && end.trim().parse::<f64>().is_ok_and(f64::is_finite)
        }),
        "percentage" => is_percentage_literal(trimmed),
        "vec2" => vector_component_count(trimmed) == Some(2),
        "vec3" => vector_component_count(trimmed) == Some(3),
        "ipv4" => trimmed.parse::<std::net::Ipv4Addr>().is_ok(),
        "ipv4.port" => trimmed.split_once(':').is_some_and(|(ip, port)| {
            !ip.contains(':')
                && ip.parse::<std::net::Ipv4Addr>().is_ok()
                && port.parse::<u16>().is_ok()
        }),
        "ipv6" => trimmed.parse::<std::net::Ipv6Addr>().is_ok(),
        "ipv6.port" => {
            crate::validators::split_ipv6_port_parts(trimmed).is_some_and(|(ip, port)| {
                ip.parse::<std::net::Ipv6Addr>().is_ok() && port.parse::<u16>().is_ok()
            })
        }
        "cidr" => trimmed.parse::<ipnet::IpNet>().is_ok(),
        "cidr.port" => {
            crate::validators::split_cidr_port_parts(trimmed).is_some_and(|(cidr, port)| {
                cidr.parse::<ipnet::IpNet>().is_ok() && port.parse::<u16>().is_ok()
            })
        }
        "mac" => is_mac_address(trimmed),
        "uuid" => uuid::Uuid::parse_str(trimmed).is_ok(),
        "port" => trimmed.parse::<u16>().is_ok(),
        "url" => trimmed.contains("://"),
        "regex" => trimmed.starts_with("y'") && trimmed.ends_with('\''),
        "email" => trimmed.contains('@') && trimmed.contains('.'),
        _ => false,
    }
}

pub fn is_bool_literal(value: &str) -> bool {
    let Some(value) = value.trim().strip_prefix('@') else {
        return false;
    };
    value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false")
}

pub fn is_bare_bool_literal(value: &str) -> bool {
    let value = value.trim();
    !value.starts_with('@')
        && (value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false"))
}

fn is_mac_address(value: &str) -> bool {
    let clean = value.replace([':', '-', '.'], "");
    if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    matches!(clean.len(), 12 | 16 | 20 | 40)
}

fn is_percentage_literal(value: &str) -> bool {
    value
        .strip_suffix('%')
        .and_then(|number| number.parse::<f64>().ok())
        .is_some_and(f64::is_finite)
}

fn vector_component_count(value: &str) -> Option<usize> {
    let inner = value.strip_prefix('(')?.strip_suffix(')')?.trim();
    if inner.is_empty() {
        return None;
    }
    let parts: Vec<&str> = if inner.contains(',') {
        inner.split(',').map(str::trim).collect()
    } else {
        inner.split_whitespace().collect()
    };
    if parts.is_empty() || parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    if parts
        .iter()
        .all(|part| part.parse::<f64>().is_ok_and(f64::is_finite))
    {
        Some(parts.len())
    } else {
        None
    }
}

/// Infers a short description of the actual argument type for error messages.
pub fn describe_arg_type(value: &str) -> &str {
    let trimmed = value.trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
    {
        return "string";
    }
    if is_bool_literal(trimmed) {
        return "bool";
    }
    if is_bare_bool_literal(trimmed) {
        return "unprefixed bool";
    }
    if trimmed.split_once('~').is_some_and(|(start, end)| {
        start.trim().parse::<f64>().is_ok() && end.trim().parse::<f64>().is_ok()
    }) {
        return "range";
    }
    if is_percentage_literal(trimmed) {
        return "percentage";
    }
    if let Some(components) = vector_component_count(trimmed) {
        return match components {
            2 => "vec2",
            3 => "vec3",
            4 => "rgba",
            _ => "vector",
        };
    }
    if trimmed.parse::<i64>().is_ok() {
        return "int";
    }
    if trimmed.parse::<f64>().is_ok() {
        return "float";
    }
    if trimmed.parse::<std::net::Ipv4Addr>().is_ok() {
        return "ipv4";
    }
    if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        return "ipv6";
    }
    if trimmed.parse::<ipnet::IpNet>().is_ok() {
        return "cidr";
    }
    if trimmed.split_once(':').is_some_and(|(ip, port)| {
        !ip.contains(':') && ip.parse::<std::net::Ipv4Addr>().is_ok() && port.parse::<u16>().is_ok()
    }) {
        return "ipv4.port";
    }
    if crate::validators::split_ipv6_port_parts(trimmed).is_some_and(|(ip, port)| {
        ip.parse::<std::net::Ipv6Addr>().is_ok() && port.parse::<u16>().is_ok()
    }) {
        return "ipv6.port";
    }
    if crate::validators::split_cidr_port_parts(trimmed).is_some_and(|(cidr, port)| {
        cidr.parse::<ipnet::IpNet>().is_ok() && port.parse::<u16>().is_ok()
    }) {
        return "cidr.port";
    }
    if is_mac_address(trimmed) {
        return "mac";
    }
    if uuid::Uuid::parse_str(trimmed).is_ok() {
        return "uuid";
    }
    if trimmed.parse::<u16>().is_ok() {
        return "port";
    }
    if trimmed.contains("://") {
        return "url";
    }
    if trimmed.starts_with("y'") && trimmed.ends_with('\'') {
        return "regex";
    }
    if trimmed.contains('@') {
        return "email";
    }
    "unknown"
}

/// Resolves which `TemplateInfo` to use for a call by arity then by argument types.
pub fn select_template<'a>(
    name: &str,
    args: &[String],
    templates: &'a HashMap<String, Vec<TemplateInfo>>,
) -> Result<&'a TemplateInfo, TemplateError> {
    let candidates = templates
        .get(name)
        .ok_or_else(|| TemplateError::unknown(name, vec![]))?;

    let arity_matches: Vec<&TemplateInfo> = candidates
        .iter()
        .filter(|template| template.params.len() == args.len())
        .collect();

    if arity_matches.is_empty() {
        let available = candidates
            .iter()
            .map(|template| template.signature())
            .collect();
        let expected = candidates
            .first()
            .map_or(0, |template| template.params.len());
        return Err(if candidates.len() == 1 {
            TemplateError::arity(name, expected, args.len(), vec![], available)
        } else {
            TemplateError::no_matching_overload(name, expected, args.len(), vec![], available)
        });
    }

    let mut best: Option<(&TemplateInfo, usize)> = None;
    let mut first_mismatch: Option<(usize, String, String)> = None;

    for template in &arity_matches {
        let mut matches = true;
        let mut score = 0usize;

        for (index, arg) in args.iter().enumerate() {
            let param_type = template.param_type(index);
            if type_matches(arg, param_type) {
                score += match param_type.map(str::to_ascii_lowercase).as_deref() {
                    None => 1,
                    _ => 3,
                };
            } else {
                matches = false;
                if first_mismatch.is_none() {
                    first_mismatch = Some((
                        index,
                        param_type.unwrap_or(UNTYPED_TYPE_LABEL).to_string(),
                        describe_arg_type(arg).to_string(),
                    ));
                }
                break;
            }
        }

        if matches && best.map_or(true, |(_, best_score)| score > best_score) {
            best = Some((template, score));
        }
    }

    if let Some((template, _)) = best {
        return Ok(template);
    }

    if arity_matches.len() == 1 {
        let (arg_index, expected_type, actual_type) = first_mismatch.unwrap_or((
            0,
            arity_matches[0]
                .param_type(0)
                .unwrap_or(UNTYPED_TYPE_LABEL)
                .to_string(),
            "unknown".to_string(),
        ));
        return Err(TemplateError::type_mismatch(
            name,
            vec![],
            arg_index,
            &expected_type,
            &actual_type,
        ));
    }

    let available = candidates
        .iter()
        .map(|template| template.signature())
        .collect();
    let expected = arity_matches
        .first()
        .map_or(0, |template| template.params.len());
    let mut error =
        TemplateError::no_matching_overload(name, expected, args.len(), vec![], available);
    if let Some((arg_index, expected_type, actual_type)) = first_mismatch {
        error.arg_index = Some(arg_index);
        error.expected_type = Some(expected_type);
        error.actual_type = Some(actual_type);
    }
    Err(error)
}

fn expand_template(
    name: &str,
    args: &[String],
    templates: &HashMap<String, Vec<TemplateInfo>>,
    stack: &mut Vec<String>,
) -> Result<Vec<ExpandedField>, TemplateError> {
    if stack.iter().any(|item| item == name) {
        let mut chain = stack.clone();
        chain.push(name.to_string());
        return Err(TemplateError::cycle(name, chain));
    }

    if stack.len() >= MAX_TEMPLATE_DEPTH {
        return Err(TemplateError::depth(name, stack.clone()));
    }

    let template = select_template(name, args, templates)?;

    stack.push(name.to_string());
    let mut fields = Vec::new();

    for field in template
        .node
        .descendants()
        .filter(|node| node.kind() == YtlKind::Field)
    {
        if nearest_template(&field).as_ref() != Some(&template.node) {
            continue;
        }

        let Some(field_name) = field
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .find(|token| token.kind() == YtlKind::FieldName)
        else {
            continue;
        };

        let values = field
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .filter(|token| matches!(token.kind(), YtlKind::FieldValue | YtlKind::Reference))
            .map(|token| substitute(token.text().trim(), &template.params, args))
            .collect::<Vec<_>>();

        let field_name = field_name.text().trim().to_string();
        let raw_field = field.text().to_string();
        let raw_value = raw_field
            .trim_start()
            .strip_prefix(&field_name)
            .unwrap_or(&raw_field)
            .trim();

        let inherited_type =
            inherited_type_for(&raw_value, &template.params, &template.param_types);

        fields.push(ExpandedField {
            name: field_name,
            values,
            value_text: substitute(raw_value, &template.params, args),
            source: field.clone(),
            inherited_type,
        });
    }

    for block in template
        .node
        .descendants()
        .filter(|node| node.kind() == YtlKind::Block)
    {
        if nearest_template(&block).as_ref() != Some(&template.node) {
            continue;
        }

        let Some(call_node) = block
            .children()
            .find(|child| child.kind() == YtlKind::TemplateCall)
        else {
            continue;
        };

        let Some(call_name) = call_node
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .find(|token| token.kind() == YtlKind::TemplateCallName)
        else {
            continue;
        };

        let (nested_args, _) = call_node
            .children()
            .find(|child| child.kind() == YtlKind::TemplateArgs)
            .map(|args_node| collect_args(&args_node))
            .unwrap_or_default();
        let nested_args = nested_args
            .iter()
            .map(|arg| substitute(arg, &template.params, args))
            .collect::<Vec<_>>();

        let mut nested = expand_template(call_name.text().trim(), &nested_args, templates, stack)?;
        fields.append(&mut nested);
    }

    stack.pop();
    Ok(fields)
}

pub fn expand_call(
    call: &TemplateCallInfo,
    templates: &HashMap<String, Vec<TemplateInfo>>,
) -> Result<Vec<ExpandedField>, TemplateError> {
    let mut stack = Vec::new();
    expand_template(&call.template_name, &call.args, templates, &mut stack)
}

/// Determines whether a raw field value is a direct reference to a typed
/// parameter (e.g. `address ip` where `ip > ipv4`), returning that type so
/// validation can inherit it.
fn inherited_type_for(
    raw_value: &str,
    params: &[String],
    param_types: &[Option<String>],
) -> Option<String> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Skip explicit typed headers: `> type value`
    if trimmed.starts_with('>') {
        return None;
    }
    // Simple parameter reference `ip` (possibly part of a range `ip~ip`).
    for (index, param) in params.iter().enumerate() {
        if trimmed == param.as_str() {
            if let Some(ty) = param_types.get(index).and_then(|t| t.as_deref()) {
                return Some(ty.to_string());
            }
        }
    }
    None
}

pub fn nearest_template(node: &SyntaxNode) -> Option<SyntaxNode> {
    let mut current = node.parent();
    while let Some(ancestor) = current {
        if ancestor.kind() == YtlKind::TemplateDecl {
            return Some(ancestor);
        }
        current = ancestor.parent();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cst_parser::parse_to_cst;
    use crate::lexer::tokenize;
    use crate::syntax::SyntaxNode;

    fn parse(text: &str) -> SyntaxNode {
        SyntaxNode::new_root(parse_to_cst(&tokenize(text)))
    }

    #[test]
    fn collects_templates_and_calls() {
        let cst = parse(
            "Template CreateSword(sword_name, min_dmg, max_dmg):\n    name sword_name\n    damage min_dmg~max_dmg\n\nIronSword: CreateSword(\"Iron Sword\", 5, 10)\n",
        );
        let templates = collect_templates(&cst);
        let calls = find_calls(&cst);

        assert_eq!(
            templates["CreateSword"][0].params,
            ["sword_name", "min_dmg", "max_dmg"]
        );
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].block_name, "IronSword");
        assert_eq!(calls[0].template_name, "CreateSword");
        assert_eq!(calls[0].args, ["\"Iron Sword\"", "5", "10"]);
    }

    #[test]
    fn parses_typed_params() {
        let cst = parse(
            "Template WebNode(node_name > string, ip > ipv4, listen_port > port):\n    name node_name\n",
        );
        let templates = collect_templates(&cst);
        let info = &templates["WebNode"][0];
        assert_eq!(info.params, ["node_name", "ip", "listen_port"]);
        assert_eq!(info.param_type(0), Some("string"));
        assert_eq!(info.param_type(1), Some("ipv4"));
        assert_eq!(info.param_type(2), Some("port"));
        assert_eq!(
            info.signature(),
            "node_name > string, ip > ipv4, listen_port > port"
        );
    }

    #[test]
    fn every_template_type_matches_its_examples() {
        let examples = [
            ("string", "\"hello\""),
            ("int", "-42"),
            ("float", "1.5"),
            ("bool", "@true"),
            ("range", "1~10"),
            ("percentage", "12%"),
            ("vec2", "(1, 2)"),
            ("vec3", "(1, 2, 3)"),
            ("ipv4", "192.0.2.1"),
            ("ipv6", "2001:db8::1"),
            ("cidr", "192.0.2.0/24"),
            ("mac", "aa:bb:cc:dd:ee:ff"),
            ("uuid", "01890a5d-ac96-774b-bcce-b302099a8057"),
            ("port", "8080"),
            ("email", "user@example.com"),
            ("url", "https://example.com/"),
            ("regex", "y'^[a-z]+$'"),
        ];

        for (ty, value) in examples {
            assert!(
                TEMPLATE_TYPES.iter().any(|(name, _)| *name == ty),
                "{ty} must be part of TEMPLATE_TYPES"
            );
            assert!(type_matches(value, Some(ty)), "{value} must match {ty}");
        }
        assert!(!TEMPLATE_TYPES.iter().any(|(name, _)| *name == "var"));
    }

    #[test]
    fn bool_type_requires_at_prefix() {
        for valid in ["@true", "@false", "@TRUE"] {
            assert!(type_matches(valid, Some("bool")), "{valid} must match bool");
            assert_eq!(describe_arg_type(valid), "bool");
        }
        for bare in ["true", "false", "TRUE"] {
            assert!(!type_matches(bare, Some("bool")), "{bare} must not match bool");
            assert!(is_bare_bool_literal(bare));
        }
    }

    #[test]
    fn vec_types_require_exact_finite_arity() {
        for valid in ["(1, 2)", "(1 2)", "(-1.5, 2e2)"] {
            assert!(type_matches(valid, Some("vec2")), "{valid} must match vec2");
            assert_eq!(describe_arg_type(valid), "vec2");
        }
        for valid in ["(1, 2, 3)", "(1 2 3)"] {
            assert!(type_matches(valid, Some("vec3")), "{valid} must match vec3");
            assert_eq!(describe_arg_type(valid), "vec3");
        }
        for invalid in ["(1, 2, 3)", "(1,)", "(1, 2, 3, 4)", "(NaN, 1)", "(inf, 1)", "1 2"] {
            assert!(!type_matches(invalid, Some("vec2")), "{invalid} must not match vec2");
        }
        for invalid in ["(1, 2)", "(1, 2, 3, 4)", "(1, 2, NaN)", "(1, 2, inf)"] {
            assert!(!type_matches(invalid, Some("vec3")), "{invalid} must not match vec3");
        }
    }

    #[test]
    fn collects_nested_vector_arguments_as_one_argument() {
        let cst = parse(
            "Template Hit(offset > vec2, normal > vec3, active > bool):\n    offset offset\n    normal normal\n    active active\n\nAttack: Hit((0, 5), (0, 0, 1), @true)\n",
        );
        let calls = find_calls(&cst);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].args, ["(0, 5)", "(0, 0, 1)", "@true"]);

        let spaced = parse(
            "Template Pair(offset > vec2, active > bool):\n    offset offset\n    active active\n\nCall: Pair((0 5), @false)\n",
        );
        let calls = find_calls(&spaced);
        assert_eq!(calls[0].args, ["(0 5)", "@false"]);
    }

    #[test]
    fn percentage_type_requires_finite_number_and_percent_sign() {
        for valid in ["0%", "12%", "-12.5%", "1e2%"] {
            assert!(type_matches(valid, Some("percentage")), "{valid} must match");
            assert_eq!(describe_arg_type(valid), "percentage");
        }
        for invalid in ["12", "%", "abc%", "12 %", "NaN%", "inf%"] {
            assert!(!type_matches(invalid, Some("percentage")), "{invalid} must not match");
        }
    }

    #[test]
    fn selects_overload_by_type() {
        let cst = parse(
            "Template T(x > int):\n    name x\nTemplate T(x > string):\n    name x\nCall: T(42)\n",
        );
        let templates = collect_templates(&cst);
        let calls = find_calls(&cst);
        let call = calls.iter().find(|c| c.block_name == "Call").unwrap();
        let fields = expand_call(call, &templates).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].values, ["42"]);
    }

    #[test]
    fn no_matching_overload_lists_signatures() {
        let cst = parse(
            "Template T(x > int):\n    name x\nTemplate T(x > string):\n    name x\nCall: T(42.5)\n",
        );
        let templates = collect_templates(&cst);
        let calls = find_calls(&cst);
        let call = calls.iter().find(|c| c.block_name == "Call").unwrap();
        let err = expand_call(call, &templates).unwrap_err();
        assert_eq!(err.kind, TemplateErrorKind::NoMatchingOverload);
        assert!(!err.available.is_empty());
    }

    #[test]
    fn inherits_param_type_into_body_field() {
        let cst = parse("Template WebNode(ip > ipv4):\n    address ip\nCall: WebNode(8.8.8.8)\n");
        let templates = collect_templates(&cst);
        let calls = find_calls(&cst);
        let call = calls.iter().find(|c| c.template_name == "WebNode").unwrap();
        let fields = expand_call(call, &templates).unwrap();
        assert_eq!(fields[0].inherited_type, Some("ipv4".to_string()));
    }

    #[test]
    fn single_typed_parameter_rejects_wrong_argument_type() {
        let cst = parse("Template WebNode(ip > ipv4):\n    address ip\nCall: WebNode(not-an-ip)\n");
        let templates = collect_templates(&cst);
        let calls = find_calls(&cst);
        let call = calls.iter().find(|c| c.template_name == "WebNode").unwrap();
        let err = expand_call(call, &templates).unwrap_err();
        assert_eq!(err.kind, TemplateErrorKind::TypeMismatch);
        assert_eq!(err.arg_index, Some(0));
        assert_eq!(err.expected_type.as_deref(), Some("ipv4"));
    }

    #[test]
    fn expands_fields_and_detects_arity_and_recursion() {
        let cst = parse(
            "Template Inner(value):\n    damage value\nTemplate Outer(name):\n    name name\n    Inner: Inner(name)\nCall: Outer(\"Blade\")\n",
        );
        let templates = collect_templates(&cst);
        let calls = find_calls(&cst);
        let call = calls.iter().find(|call| call.block_name == "Call").unwrap();
        let fields = expand_call(call, &templates).unwrap();

        assert!(
            fields
                .iter()
                .any(|field| field.name == "name" && field.values == ["\"Blade\""])
        );
        assert!(
            fields
                .iter()
                .any(|field| field.name == "damage" && field.values == ["\"Blade\""])
        );

        let recursive =
            parse("Template A(x):\n    B: B(x)\nTemplate B(x):\n    A: A(x)\nCall: A(1)\n");
        let templates = collect_templates(&recursive);
        let calls = find_calls(&recursive);
        let call = calls.iter().find(|call| call.block_name == "Call").unwrap();
        let error = expand_call(call, &templates).unwrap_err();
        assert_eq!(error.kind, TemplateErrorKind::Cycle);
    }
}
