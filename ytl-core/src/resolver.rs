use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use indexmap::IndexMap;
use rowan::{NodeOrToken, TextRange};

use crate::lexer::{TokenKind, tokenize};
use crate::locales::{self, Locale};
use crate::model::{BlockFields, ResolvedDocument, ResolvedField, ResolvedValue};
use crate::syntax::{SyntaxNode, YtlKind};
use crate::templates::{self, TemplateCallInfo, TemplateInfo};
use crate::utils::{read_ytl_file, resolve_path};
use crate::validators;

const MAX_RESOLVE_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveErrorKind {
    UnknownParent,
    CyclicInheritance,
    ConstViolation,
    InvalidValue,
    SyntaxError,
    UnknownRealm,
}

pub type ResolveErrorType = ResolveErrorKind;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveError {
    pub kind: ResolveErrorKind,
    pub error_type: ResolveErrorKind,
    pub message: String,
    pub range: Option<TextRange>,
}

impl ResolveError {
    pub fn new(
        kind: ResolveErrorKind,
        message: impl Into<String>,
        range: Option<TextRange>,
    ) -> Self {
        Self {
            kind,
            error_type: kind,
            message: message.into(),
            range,
        }
    }

    pub fn error_type(&self) -> ResolveErrorKind {
        self.error_type
    }
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ResolveError {}

pub fn resolve(
    root: &SyntaxNode,
    active_realm: Option<&str>,
) -> Result<ResolvedDocument, Vec<ResolveError>> {
    resolve_with_base_dir(root, active_realm, Path::new("."))
}

pub fn resolve_with_base_dir(
    root: &SyntaxNode,
    active_realm: Option<&str>,
    base_dir: &Path,
) -> Result<ResolvedDocument, Vec<ResolveError>> {
    resolve_with_realms(root, active_realm, base_dir).map(|(document, _)| document)
}

pub fn resolve_with_realms(
    root: &SyntaxNode,
    active_realm: Option<&str>,
    base_dir: &Path,
) -> Result<(ResolvedDocument, Vec<String>), Vec<ResolveError>> {
    let mut resolver = Resolver::new(root, active_realm, base_dir);
    let document = resolver.resolve_document(root)?;
    Ok((document, resolver.available_realms))
}

struct Resolver {
    active_realm: Option<String>,
    matched_realm: bool,
    available_realms: Vec<String>,
    templates: HashMap<String, Vec<TemplateInfo>>,
    template_calls: HashMap<usize, TemplateCallInfo>,
    blocks_by_key: HashMap<String, SyntaxNode>,
    blocks_by_name: HashMap<String, Vec<SyntaxNode>>,
    included: HashSet<PathBuf>,
    errors: Vec<ResolveError>,
    locale: Locale,
}

impl Resolver {
    fn new(root: &SyntaxNode, active_realm: Option<&str>, base_dir: &Path) -> Self {
        let templates = templates::collect_templates(root);
        let mut template_calls = HashMap::new();
        for call in templates::find_calls(root) {
            if call
                .block_node
                .ancestors()
                .any(|ancestor| ancestor.kind() == YtlKind::TemplateDecl)
            {
                continue;
            }
            template_calls.insert(usize::from(call.block_node.text_range().start()), call);
        }

        let mut resolver = Self {
            active_realm: active_realm.map(str::to_string),
            matched_realm: false,
            available_realms: Vec::new(),
            templates,
            template_calls,
            blocks_by_key: HashMap::new(),
            blocks_by_name: HashMap::new(),
            included: HashSet::new(),
            errors: Vec::new(),
            locale: locales::load_locale("en"),
        };
        resolver.index_blocks(root, "");
        resolver.load_includes(root, base_dir, 0);
        resolver
    }

    fn reject_attach(&mut self, node: &SyntaxNode) -> bool {
        if field_name(node).as_deref() != Some("Attach") {
            return false;
        }
        let message = self.locale.attach_not_supported.clone();
        self.errors.push(ResolveError::new(
            ResolveErrorKind::InvalidValue,
            message,
            Some(node.text_range()),
        ));
        true
    }

    fn resolve_document(
        &mut self,
        root: &SyntaxNode,
    ) -> Result<ResolvedDocument, Vec<ResolveError>> {
        self.check_syntax_errors(root);

        let mut document_root = IndexMap::new();
        for child in root.children() {
            if matches!(child.kind(), YtlKind::Field | YtlKind::ConstKeyword) {
                self.reject_attach(&child);
                continue;
            }
            if child.kind() != YtlKind::Block {
                continue;
            }
            let Some(name) = direct_block_name(&child) else {
                continue;
            };
            let value = self.resolve_block_value(&child, &mut Vec::new(), true);
            document_root.insert(name, value);
        }

        if let Some(active_realm) = self.active_realm.clone()
            && !self.matched_realm
        {
            self.errors.push(ResolveError::new(
                ResolveErrorKind::UnknownRealm,
                format!("unknown realm '{active_realm}'"),
                None,
            ));
        }

        if self.errors.is_empty() {
            Ok(ResolvedDocument {
                root: document_root,
            })
        } else {
            Err(std::mem::take(&mut self.errors))
        }
    }

    fn check_syntax_errors(&mut self, root: &SyntaxNode) {
        for element in root.descendants_with_tokens() {
            let (kind, text, range) = match element {
                NodeOrToken::Node(node) => {
                    (node.kind(), node.text().to_string(), node.text_range())
                }
                NodeOrToken::Token(token) => {
                    (token.kind(), token.text().to_string(), token.text_range())
                }
            };
            if kind == YtlKind::Error {
                self.errors.push(ResolveError::new(
                    ResolveErrorKind::SyntaxError,
                    format!("syntax error near `{}`", text.trim()),
                    Some(range),
                ));
            }
        }
    }

    fn index_blocks(&mut self, node: &SyntaxNode, prefix: &str) {
        for child in node.children() {
            if child.kind() != YtlKind::Block {
                continue;
            }
            let Some(name) = direct_block_name(&child) else {
                continue;
            };
            let key = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            self.blocks_by_key
                .entry(key.clone())
                .or_insert_with(|| child.clone());
            let entries = self.blocks_by_name.entry(name).or_default();
            if !entries.iter().any(|existing| same_node(existing, &child)) {
                entries.push(child.clone());
            }
            self.index_blocks(&child, &key);
        }
    }

    fn load_includes(&mut self, node: &SyntaxNode, current_dir: &Path, depth: usize) {
        if depth >= MAX_RESOLVE_DEPTH {
            return;
        }
        let mut include_fields = Vec::new();
        for child in node.children() {
            if matches!(child.kind(), YtlKind::Field | YtlKind::ConstKeyword)
                && field_name(&child).as_deref() == Some("Include")
            {
                include_fields.push(child);
            }
        }
        for field in include_fields {
            let raw = raw_field_value(&field);
            for part in raw.split(',') {
                let path_text = strip_quotes(part.trim());
                let rel_path = path_text.strip_prefix("ytl://").unwrap_or(path_text);
                if rel_path.is_empty() {
                    continue;
                }
                let target_path = resolve_path(rel_path, current_dir, None);
                let normalized = target_path
                    .canonicalize()
                    .unwrap_or_else(|_| target_path.clone());
                if !self.included.insert(normalized) {
                    continue;
                }
                let Some((_text, cst)) = read_ytl_file(&target_path) else {
                    continue;
                };
                for (name, mut infos) in templates::collect_templates(&cst) {
                    self.templates.entry(name).or_default().append(&mut infos);
                }
                self.index_blocks(&cst, "");
                let next_dir = target_path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| current_dir.to_path_buf());
                self.load_includes(&cst, &next_dir, depth + 1);
            }
        }
    }

    fn resolve_block_value(
        &mut self,
        block: &SyntaxNode,
        stack: &mut Vec<String>,
        apply_realm: bool,
    ) -> ResolvedValue {
        if let Some(items) = self.resolve_list_block(block, stack) {
            return ResolvedValue::Array(items);
        }
        ResolvedValue::Block(self.resolve_block(block, stack, apply_realm))
    }

    fn resolve_list_block(
        &mut self,
        block: &SyntaxNode,
        stack: &[String],
    ) -> Option<Vec<ResolvedValue>> {
        if block.children().next().is_some() {
            return None;
        }

        let text = block.text().to_string();
        let newline = text.find(['\n', '\r'])?;
        let inner = &text[newline..];
        let lines: Vec<&str> = inner.split('\n').collect();
        let tokens = tokenize(inner);

        struct LineSpan {
            line: usize,
            start: usize,
            end: usize,
            has_value: bool,
            has_comment: bool,
        }

        let mut spans: Vec<LineSpan> = Vec::new();
        for token in &tokens {
            let span = match spans.last_mut() {
                Some(span) if span.line == token.line => span,
                _ => {
                    spans.push(LineSpan {
                        line: token.line,
                        start: token.char,
                        end: token.char,
                        has_value: false,
                        has_comment: false,
                    });
                    spans.last_mut().unwrap()
                }
            };

            match token.kind {
                TokenKind::Comment => {
                    if !span.has_comment {
                        span.end = token.char;
                        span.has_comment = true;
                    }
                }
                TokenKind::Whitespace | TokenKind::Newline => {}
                _ => {
                    if span.has_comment {
                        continue;
                    }
                    if !span.has_value {
                        span.start = token.char;
                        span.has_value = true;
                    }
                    span.end = token.char + token.text.chars().count();
                }
            }
        }

        let range = block.text_range();
        let mut items = Vec::new();
        for span in spans {
            if !span.has_value || span.end <= span.start {
                continue;
            }
            let line = lines.get(span.line).copied().unwrap_or("");
            let raw: String = line
                .chars()
                .skip(span.start)
                .take(span.end.saturating_sub(span.start))
                .collect();
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            let (type_hint, raw_value) = split_type_hint(raw);
            let value = self.parse_value(type_hint.as_deref(), &raw_value, range, stack);
            items.push(value);
        }

        (!items.is_empty()).then_some(items)
    }

    fn resolve_block(
        &mut self,
        block: &SyntaxNode,
        stack: &mut Vec<String>,
        apply_realm: bool,
    ) -> BlockFields {
        let key = block_path(block);
        if stack.len() >= MAX_RESOLVE_DEPTH || stack.iter().any(|item| item == &key) {
            self.errors.push(ResolveError::new(
                ResolveErrorKind::CyclicInheritance,
                if stack.len() >= MAX_RESOLVE_DEPTH {
                    format!("inheritance depth exceeded while resolving block `{key}`")
                } else {
                    format!("cyclic inheritance detected for block `{key}`")
                },
                Some(block.text_range()),
            ));
            return IndexMap::new();
        }

        stack.push(key);
        let mut fields = IndexMap::new();

        let parent_names = block_parents(block);
        for (parent_name, parent_range) in parent_names {
            if let Some(parent_block) = self.find_block(&parent_name, block) {
                let inherited = self.resolve_block(&parent_block, stack, false);
                self.merge_fields(
                    &mut fields,
                    inherited,
                    ResolveErrorKind::ConstViolation,
                    parent_range,
                );
            } else {
                self.errors.push(ResolveError::new(
                    ResolveErrorKind::UnknownParent,
                    format!("unknown parent block `{parent_name}`"),
                    Some(parent_range),
                ));
            }
        }

        self.apply_template_call(block, &mut fields, stack);

        let mut realms = Vec::new();
        let mut mutations = Vec::new();
        let direct_children: Vec<SyntaxNode> = block.children().collect();
        for child in &direct_children {
            match child.kind() {
                YtlKind::Field | YtlKind::ConstKeyword => {
                    if self.reject_attach(child) {
                        continue;
                    }
                    let Some(name) = field_name(child) else {
                        continue;
                    };
                    if name == "Include" {
                        continue;
                    }
                    if let Some((kind, base)) = array_mutation_parts(&name) {
                        mutations.push((child.clone(), kind, base));
                        continue;
                    }
                    let field = self.resolve_field_node(child, stack);
                    self.merge_single_field(&mut fields, &name, field, child.text_range());
                }
                YtlKind::Block => {
                    let Some(name) = direct_block_name(child) else {
                        continue;
                    };
                    let nested = self.resolve_block_value(child, stack, apply_realm);
                    let field = ResolvedField::new(nested);
                    self.merge_single_field(&mut fields, &name, field, child.text_range());
                }
                YtlKind::Realm => realms.push(child.clone()),
                _ => {}
            }
        }

        for (node, kind, base) in mutations {
            self.apply_array_mutation(&node, kind, &base, &mut fields, stack);
        }

        for realm in &realms {
            if let Some(name) = realm_name(realm)
                && !self.available_realms.contains(&name)
            {
                self.available_realms.push(name);
            }
        }

        if let Some(active_realm) = self.active_realm.clone() {
            for realm in realms {
                if realm_name(&realm).as_deref() != Some(active_realm.as_str()) {
                    continue;
                }
                self.matched_realm = true;
                if apply_realm {
                    self.apply_realm(&realm, &mut fields, stack);
                }
            }
        }

        stack.pop();
        fields
    }

    fn apply_template_call(
        &mut self,
        block: &SyntaxNode,
        fields: &mut BlockFields,
        stack: &[String],
    ) {
        let start = usize::from(block.text_range().start());
        let Some(call) = self.template_calls.get(&start).cloned() else {
            return;
        };
        match templates::expand_call(&call, &self.templates) {
            Ok(expanded) => {
                for field in expanded {
                    if field.name == "Attach" {
                        let message = self.locale.attach_not_supported.clone();
                        self.errors.push(ResolveError::new(
                            ResolveErrorKind::InvalidValue,
                            message,
                            Some(field.source.text_range()),
                        ));
                        continue;
                    }
                    let raw = field.value_text.trim();
                    let (explicit_type, raw_value) = split_type_hint(raw);
                    let type_hint = explicit_type.as_deref().or(field.inherited_type.as_deref());
                    let value =
                        self.parse_value(type_hint, &raw_value, field.source.text_range(), stack);
                    let resolved = if field.name.starts_with('+') {
                        continue;
                    } else {
                        ResolvedField::new(value)
                    };
                    self.merge_single_field(
                        fields,
                        &field.name,
                        resolved,
                        field.source.text_range(),
                    );
                }
            }
            Err(error) => {
                self.errors.push(ResolveError::new(
                    ResolveErrorKind::InvalidValue,
                    format!(
                        "cannot expand template `{}`: {:?}",
                        call.template_name, error.kind
                    ),
                    Some(call.call_node.text_range()),
                ));
            }
        }
    }

    fn apply_realm(
        &mut self,
        realm: &SyntaxNode,
        fields: &mut BlockFields,
        stack: &mut Vec<String>,
    ) {
        let children: Vec<SyntaxNode> = realm.children().collect();
        let mut mutations = Vec::new();
        for child in children {
            match child.kind() {
                YtlKind::Field | YtlKind::ConstKeyword => {
                    if self.reject_attach(&child) {
                        continue;
                    }
                    let Some(name) = field_name(&child) else {
                        continue;
                    };
                    if name == "Include" {
                        continue;
                    }
                    if let Some((kind, base)) = array_mutation_parts(&name) {
                        mutations.push((child.clone(), kind, base));
                        continue;
                    }
                    let field = self.resolve_field_node(&child, stack);
                    self.merge_single_field(fields, &name, field, child.text_range());
                }
                YtlKind::Block => {
                    let Some(name) = direct_block_name(&child) else {
                        continue;
                    };
                    let nested = self.resolve_block_value(&child, stack, true);
                    let field = ResolvedField::new(nested);
                    self.merge_single_field(fields, &name, field, child.text_range());
                }
                _ => {}
            }
        }
        for (node, kind, base) in mutations {
            self.apply_array_mutation(&node, kind, &base, fields, stack);
        }
    }

    fn apply_array_mutation(
        &mut self,
        node: &SyntaxNode,
        kind: char,
        base: &str,
        fields: &mut BlockFields,
        stack: &[String],
    ) {
        let raw = raw_field_value(node);
        let (explicit_type, raw_value) = split_type_hint(&raw);
        let Some(existing) = fields.get(base) else {
            if kind == '+' {
                let type_hint = explicit_type.or_else(|| self.mutation_type_hint(node, base));
                let parsed = self.parse_value(
                    type_hint.as_deref(),
                    &raw_value,
                    node.text_range(),
                    stack,
                );
                let items = match parsed {
                    ResolvedValue::Array(items) => items,
                    other => vec![other],
                };
                fields.insert(
                    base.to_string(),
                    ResolvedField::new(ResolvedValue::Array(items)),
                );
            } else {
                self.errors.push(ResolveError::new(
                    ResolveErrorKind::InvalidValue,
                    format!(
                        "{}\n{}",
                        self.locale.remove_field_not_found,
                        self.locale
                            .remove_field_not_found_msg
                            .replacen("{}", base, 1)
                            .replacen("{}", base, 1)
                    ),
                    Some(node.text_range()),
                ));
            }
            return;
        };
        if !matches!(existing.value, ResolvedValue::Array(_)) {
            if kind == '-' {
                self.errors.push(ResolveError::new(
                    ResolveErrorKind::InvalidValue,
                    format!(
                        "{}\n{}",
                        self.locale.remove_field_not_array,
                        self.locale
                            .remove_field_not_array_msg
                            .replacen("{}", base, 1)
                            .replacen("{}", base, 1)
                    ),
                    Some(node.text_range()),
                ));
            }
            return;
        }
        if existing.is_const {
            self.errors.push(ResolveError::new(
                ResolveErrorKind::ConstViolation,
                format!("cannot modify const field `{base}`"),
                Some(node.text_range()),
            ));
            return;
        }

        let type_hint = explicit_type.or_else(|| self.mutation_type_hint(node, base));
        let parsed = self.parse_value(
            type_hint.as_deref(),
            &raw_value,
            node.text_range(),
            stack,
        );
        let items = match parsed {
            ResolvedValue::Array(items) => items,
            other => vec![other],
        };
        if let Some(field) = fields.get_mut(base)
            && let ResolvedValue::Array(existing) = &mut field.value
        {
            match kind {
                '+' => existing.extend(items),
                '-' => {
                    let before = existing.clone();
                    existing.retain(|item| !items.iter().any(|removed| removed == item));
                    if before.len() > existing.len() && existing.is_empty() {
                        *existing = before;
                        self.errors.push(ResolveError::new(
                            ResolveErrorKind::InvalidValue,
                            format!(
                                "{}\n{}",
                                self.locale.remove_would_empty,
                                self.locale
                                    .remove_would_empty_msg
                                    .replacen("{}", base, 1)
                            ),
                            Some(node.text_range()),
                        ));
                    }
                }
                _ => {}
            }
        }
    }

    fn mutation_type_hint(&self, node: &SyntaxNode, base: &str) -> Option<String> {
        let parent = node.parent()?;
        if parent.kind() == YtlKind::Realm {
            if let Some(type_hint) = direct_array_type_hint(&parent, base) {
                return type_hint;
            }
            let block = parent.parent()?;
            if block.kind() == YtlKind::Block {
                return self
                    .block_inherited_type_hint(&block, base, &mut Vec::new())
                    .flatten();
            }
            return None;
        }
        if parent.kind() == YtlKind::Block {
            return self
                .block_inherited_type_hint(&parent, base, &mut Vec::new())
                .flatten();
        }
        direct_array_type_hint(&parent, base).flatten()
    }

    fn block_inherited_type_hint(
        &self,
        block: &SyntaxNode,
        base: &str,
        stack: &mut Vec<String>,
    ) -> Option<Option<String>> {
        let key = block_path(block);
        if stack.len() >= MAX_RESOLVE_DEPTH || stack.iter().any(|item| item == &key) {
            return None;
        }
        stack.push(key);
        if let Some(type_hint) = direct_array_type_hint(block, base) {
            stack.pop();
            return Some(type_hint);
        }
        let result = block_parents(block)
            .into_iter()
            .rev()
            .find_map(|(parent_name, _)| {
                self.find_block(&parent_name, block)
                    .and_then(|parent| self.block_inherited_type_hint(&parent, base, stack))
            });
        stack.pop();
        result
    }

    fn resolve_field_node(&mut self, node: &SyntaxNode, stack: &[String]) -> ResolvedField {
        let is_const = node.kind() == YtlKind::ConstKeyword;
        let raw = raw_field_value(node);
        let (type_hint, raw_value) = split_type_hint(&raw);
        let value = self.parse_value(type_hint.as_deref(), &raw_value, node.text_range(), stack);
        if is_const {
            ResolvedField::constant(value)
        } else {
            ResolvedField::new(value)
        }
    }

    fn parse_value(
        &mut self,
        type_hint: Option<&str>,
        raw: &str,
        range: TextRange,
        stack: &[String],
    ) -> ResolvedValue {
        let raw = raw.trim();
        if let Some(reference) = raw.strip_prefix('*') {
            if let Some(value) = self.resolve_reference(reference, range, stack) {
                return value;
            }
            return ResolvedValue::String(raw.to_string());
        }
        if raw.starts_with('[') && raw.ends_with(']') {
            return self.parse_array(type_hint, raw, range, stack);
        }

        let hint = type_hint.map(|value| value.to_ascii_lowercase());
        if let Some(hint) = hint.as_deref() {
            if crate::utils::placeholder_name(raw).is_none() {
                self.validate_typed_value(hint, raw, range);
            }
            match hint {
                "ipv4" | "ipv6" | "cidr" | "ipv4.port" | "ipv6.port" | "cidr.port" | "mac"
                | "uuid" => return ResolvedValue::Network(raw.to_string()),
                "port" | "int" | "integer" => {
                    if let Ok(value) = raw.parse::<i64>() {
                        return ResolvedValue::Integer(value);
                    }
                    return ResolvedValue::String(raw.to_string());
                }
                "float" | "number" => {
                    if let Some(value) = self.parse_finite_f64(raw, range, "float value") {
                        return ResolvedValue::Float(value);
                    }
                    return ResolvedValue::String(raw.to_string());
                }
                "bool" | "boolean" => {
                    if let Some(value) = parse_bool_literal(raw) {
                        return ResolvedValue::Bool(value);
                    }
                    self.report_bare_bool(raw, range);
                    return ResolvedValue::String(raw.to_string());
                }
                "string" | "url" | "email" => {
                    return ResolvedValue::String(unquote_string(raw));
                }
                "regex" => {
                    return ResolvedValue::String(unquote_regex(raw));
                }
                "range" => {
                    if let Some(value) = self.parse_range(raw, range) {
                        return value;
                    }
                    return ResolvedValue::String(raw.to_string());
                }
                "percentage" | "percent" => {
                    if let Some(percent) = raw.strip_suffix('%')
                        && let Some(value) = self.parse_finite_f64(percent, range, "percentage")
                    {
                        return ResolvedValue::Percentage(value);
                    }
                    return ResolvedValue::String(raw.to_string());
                }
                "vector" | "vec2" | "vec3" | "rgba" | "color" => {
                    let expected_arity = match hint {
                        "vec2" => Some(2),
                        "vec3" => Some(3),
                        _ => None,
                    };
                    if let Some(value) = self.parse_vector(raw, range, expected_arity) {
                        return value;
                    }
                    return ResolvedValue::String(raw.to_string());
                }
                _ => {}
            }
        }

        self.parse_untyped_value(raw, range)
    }

    fn parse_array(
        &mut self,
        type_hint: Option<&str>,
        raw: &str,
        range: TextRange,
        stack: &[String],
    ) -> ResolvedValue {
        let inner = &raw[1..raw.len() - 1];
        let mut items = Vec::new();
        for element in split_array_elements(inner) {
            let element = element.trim();
            if element.is_empty() {
                continue;
            }
            items.push(self.parse_value(type_hint, element, range, stack));
        }
        ResolvedValue::Array(items)
    }

    fn parse_untyped_value(&mut self, raw: &str, range: TextRange) -> ResolvedValue {
        let raw = raw.trim();
        if raw.is_empty() {
            return ResolvedValue::String(String::new());
        }
        if let Some(pattern) = regex_literal_pattern(raw) {
            return ResolvedValue::String(pattern.to_string());
        }
        if raw.starts_with('"') || raw.starts_with('\'') {
            return ResolvedValue::String(unquote_string(raw));
        }
        if let Some(value) = parse_bool_literal(raw) {
            return ResolvedValue::Bool(value);
        }
        if is_null_literal(raw) {
            return ResolvedValue::Null;
        }
        if let Some(value) = parse_special_number_literal(raw) {
            return ResolvedValue::String(value.to_string());
        }
        if templates::is_bare_bool_literal(raw) {
            self.report_bare_bool(raw, range);
            return ResolvedValue::String(raw.to_string());
        }
        if raw.contains('~')
            && !raw.chars().any(char::is_whitespace)
            && let Some(value) = self.parse_range(raw, range)
        {
            return value;
        }
        if let Some(percent) = raw.strip_suffix('%')
            && let Some(value) = self.parse_finite_f64(percent, range, "percentage")
        {
            return ResolvedValue::Percentage(value);
        }
        if raw.starts_with('(')
            && raw.ends_with(')')
            && let Some(value) = self.parse_vector(raw, range, None)
        {
            return value;
        }
        if is_network_literal(raw) {
            return ResolvedValue::Network(raw.to_string());
        }
        if let Ok(value) = raw.parse::<i64>() {
            return ResolvedValue::Integer(value);
        }
        if raw.contains('.') || raw.contains('e') || raw.contains('E') {
            if let Some(value) = self.parse_finite_f64(raw, range, "number") {
                return ResolvedValue::Float(value);
            }
        }
        ResolvedValue::String(raw.to_string())
    }

    fn parse_range(&mut self, raw: &str, range: TextRange) -> Option<ResolvedValue> {
        let (left, right) = raw.split_once('~')?;
        if right.contains('~') {
            return None;
        }
        let min = self.parse_finite_f64(left.trim(), range, "range minimum")?;
        let max = self.parse_finite_f64(right.trim(), range, "range maximum")?;
        if min > max {
            self.errors.push(ResolveError::new(
                ResolveErrorKind::InvalidValue,
                format!("invalid range `{raw}`: minimum exceeds maximum"),
                Some(range),
            ));
        }
        Some(ResolvedValue::Range { min, max })
    }

    fn report_bare_bool(&mut self, raw: &str, range: TextRange) {
        if templates::is_bare_bool_literal(raw) {
            self.errors.push(ResolveError::new(
                ResolveErrorKind::InvalidValue,
                format!(
                    "boolean literal `{}` must use '@': write '@true' or '@false' instead",
                    raw.trim()
                ),
                Some(range),
            ));
        }
    }

    fn parse_vector(
        &mut self,
        raw: &str,
        range: TextRange,
        expected_arity: Option<usize>,
    ) -> Option<ResolvedValue> {
        let inner = raw.strip_prefix('(')?.strip_suffix(')')?.trim();
        let parts: Vec<&str> = if inner.contains(',') {
            inner.split(',').map(str::trim).collect()
        } else {
            inner.split_whitespace().collect()
        };
        if parts.len() < 2 || parts.len() > 4 {
            if let Some(expected) = expected_arity {
                self.errors.push(ResolveError::new(
                    ResolveErrorKind::InvalidValue,
                    format!(
                        "invalid vector `{raw}`: expected {expected} numeric components"
                    ),
                    Some(range),
                ));
            }
            return None;
        }
        if let Some(expected) = expected_arity {
            if parts.len() != expected {
                self.errors.push(ResolveError::new(
                    ResolveErrorKind::InvalidValue,
                    format!(
                        "invalid vector `{raw}`: expected {expected} numeric components, got {}",
                        parts.len()
                    ),
                    Some(range),
                ));
                return None;
            }
        }
        let mut numbers = Vec::with_capacity(parts.len());
        for part in &parts {
            let value = self.parse_finite_f64(part.trim(), range, "vector component")?;
            numbers.push(value);
        }
        match numbers.len() {
            2 => Some(ResolvedValue::Vector2 {
                x: numbers[0],
                y: numbers[1],
            }),
            3 => Some(ResolvedValue::Vector3 {
                x: numbers[0],
                y: numbers[1],
                z: numbers[2],
            }),
            4 => {
                let mut channels = [0u8; 4];
                for (index, value) in numbers.iter().enumerate() {
                    if value.fract() != 0.0 || *value < 0.0 || *value > 255.0 {
                        self.errors.push(ResolveError::new(
                            ResolveErrorKind::InvalidValue,
                            format!("invalid RGBA value `{raw}`"),
                            Some(range),
                        ));
                        return Some(ResolvedValue::String(raw.to_string()));
                    }
                    channels[index] = *value as u8;
                }
                Some(ResolvedValue::Rgba {
                    r: channels[0],
                    g: channels[1],
                    b: channels[2],
                    a: channels[3],
                })
            }
            _ => None,
        }
    }

    fn parse_finite_f64(&mut self, raw: &str, range: TextRange, context: &str) -> Option<f64> {
        match raw.parse::<f64>() {
            Ok(value) if value.is_finite() => Some(value),
            Ok(_) => {
                self.errors.push(ResolveError::new(
                    ResolveErrorKind::InvalidValue,
                    format!("{context} `{raw}` must be a finite number"),
                    Some(range),
                ));
                None
            }
            Err(_) => None,
        }
    }

    fn validate_typed_value(&mut self, type_key: &str, raw: &str, range: TextRange) {
        let result = match type_key {
            "ipv4" => validators::validate_ipv4(raw, &self.locale),
            "ipv6" => validators::validate_ipv6(raw, &self.locale),
            "cidr" => validators::validate_cidr(raw, &self.locale),
            "ipv4.port" => validators::validate_ipv4_port(raw, &self.locale),
            "ipv6.port" => validators::validate_ipv6_port(raw, &self.locale),
            "cidr.port" => validators::validate_cidr_port(raw, &self.locale),
            "mac" => validators::validate_mac(raw, &self.locale),
            "uuid" => validators::validate_uuid(raw, &self.locale),
            "port" => validators::validate_port(raw, &self.locale),
            "regex" => validators::validate_regex(raw, &self.locale),
            "url" => validators::validate_url(raw, &self.locale),
            "email" => validators::validate_email(raw, &self.locale),
            "range" => {
                if validators::validate_range_bounds(raw, &self.locale).is_some() {
                    return;
                }
                return;
            }
            "string" | "int" | "integer" | "float" | "number" | "bool" | "boolean"
            | "percentage" | "percent" | "vector" | "vec2" | "vec3" | "rgba" | "color" => {
                return;
            }
            _ => {
                self.errors.push(ResolveError::new(
                    ResolveErrorKind::InvalidValue,
                    format!("unknown type `{type_key}`"),
                    Some(range),
                ));
                return;
            }
        };
        if let Err(error) = result {
            self.errors.push(ResolveError::new(
                ResolveErrorKind::InvalidValue,
                format!("{}: {}", error.title, error.message),
                Some(range),
            ));
        }
    }

    fn resolve_reference(
        &mut self,
        reference: &str,
        range: TextRange,
        stack: &[String],
    ) -> Option<ResolvedValue> {
        let segments: Vec<&str> = reference.split('.').collect();
        if segments.len() < 2 || segments.iter().any(|segment| segment.is_empty()) {
            self.errors.push(ResolveError::new(
                ResolveErrorKind::InvalidValue,
                format!("invalid reference `*{reference}`"),
                Some(range),
            ));
            return None;
        }
        let field = segments.last().copied().unwrap_or_default();
        let block_path = segments[..segments.len() - 1].join(".");
        let Some(target) = self.blocks_by_key.get(&block_path).cloned() else {
            self.errors.push(ResolveError::new(
                ResolveErrorKind::InvalidValue,
                format!("unknown block `{block_path}` in reference `*{reference}`"),
                Some(range),
            ));
            return None;
        };
        let mut target_stack = stack.to_vec();
        let fields = self.resolve_block(&target, &mut target_stack, true);
        if let Some(value) = fields.get(field) {
            Some(value.value.clone())
        } else {
            self.errors.push(ResolveError::new(
                ResolveErrorKind::InvalidValue,
                format!("reference `*{reference}` does not resolve to a field"),
                Some(range),
            ));
            None
        }
    }

    fn find_block(&self, name: &str, current: &SyntaxNode) -> Option<SyntaxNode> {
        if let Some(block) = self.blocks_by_key.get(name) {
            return Some(block.clone());
        }
        let current_path = block_path(current);
        if !current_path.is_empty() {
            let nested = format!("{current_path}.{name}");
            if let Some(block) = self.blocks_by_key.get(&nested) {
                return Some(block.clone());
            }
            let mut path = current_path.as_str();
            while let Some((parent, _)) = path.rsplit_once('.') {
                if let Some(block) = self.blocks_by_key.get(&format!("{parent}.{name}")) {
                    return Some(block.clone());
                }
                path = parent;
            }
        }
        self.blocks_by_name
            .get(name)
            .and_then(|blocks| blocks.first().cloned())
    }

    fn merge_fields(
        &mut self,
        target: &mut BlockFields,
        incoming: BlockFields,
        violation_kind: ResolveErrorKind,
        range: TextRange,
    ) {
        for (name, field) in incoming {
            self.merge_single_field_with_kind(target, &name, field, violation_kind, range);
        }
    }

    fn merge_single_field(
        &mut self,
        target: &mut BlockFields,
        name: &str,
        field: ResolvedField,
        range: TextRange,
    ) {
        self.merge_single_field_with_kind(
            target,
            name,
            field,
            ResolveErrorKind::ConstViolation,
            range,
        );
    }

    fn merge_single_field_with_kind(
        &mut self,
        target: &mut BlockFields,
        name: &str,
        field: ResolvedField,
        violation_kind: ResolveErrorKind,
        range: TextRange,
    ) {
        if let Some(existing) = target.get(name)
            && existing.is_const
        {
            self.errors.push(ResolveError::new(
                violation_kind,
                format!("cannot modify const field `{name}`"),
                Some(range),
            ));
            return;
        }
        target.insert(name.to_string(), field);
    }
}

fn parse_bool_literal(raw: &str) -> Option<bool> {
    let value = raw.trim().strip_prefix('@')?;
    if value.eq_ignore_ascii_case("true") {
        Some(true)
    } else if value.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn is_null_literal(raw: &str) -> bool {
    raw.trim()
        .strip_prefix('@')
        .is_some_and(|value| {
            value.eq_ignore_ascii_case("null")
                || value.eq_ignore_ascii_case("nil")
                || value.eq_ignore_ascii_case("none")
        })
}

fn parse_special_number_literal(raw: &str) -> Option<&'static str> {
    let value = raw.trim().strip_prefix('@')?;
    if value.eq_ignore_ascii_case("nan") {
        Some("NaN")
    } else if value.eq_ignore_ascii_case("inf") {
        Some("Inf")
    } else {
        None
    }
}

fn split_array_elements(inner: &str) -> Vec<&str> {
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
            ',' | '\n' if bracket_depth == 0 && paren_depth == 0 => {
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

fn same_node(left: &SyntaxNode, right: &SyntaxNode) -> bool {
    left.text_range() == right.text_range() && left.text() == right.text()
}

fn field_name(node: &SyntaxNode) -> Option<String> {
    if !matches!(node.kind(), YtlKind::Field | YtlKind::ConstKeyword) {
        return None;
    }
    node.children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::FieldName)
        .last()
        .map(|token| token.text().trim().to_string())
        .filter(|name| !name.is_empty())
}

fn raw_field_value(node: &SyntaxNode) -> String {
    let mut value = String::new();
    let mut seen_name = false;
    let mut bracket_depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let name_tokens = node
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::FieldName)
        .count();
    let mut seen_names = 0usize;

    for token in node
        .children_with_tokens()
        .filter_map(|element| element.into_token())
    {
        match token.kind() {
            YtlKind::FieldName => {
                seen_names += 1;
                if seen_names == name_tokens {
                    seen_name = true;
                }
            }
            YtlKind::FieldValue | YtlKind::Reference if seen_name => {
                let text = token.text();
                value.push_str(text);
                update_value_bracket_depth(
                    text,
                    &mut bracket_depth,
                    &mut quote,
                    &mut escaped,
                );
            }
            YtlKind::Whitespace if seen_name => {
                let text = token.text();
                let trimmed = text.trim_start();
                if crate::lexer::is_hash_comment_start(trimmed)
                    || trimmed.starts_with("//")
                    || trimmed.starts_with("/*")
                {
                    if bracket_depth > 0 {
                        continue;
                    }
                    break;
                }
                value.push_str(text);
                update_value_bracket_depth(
                    text,
                    &mut bracket_depth,
                    &mut quote,
                    &mut escaped,
                );
            }
            _ => {}
        }
    }

    value
        .trim_start_matches([' ', '\t'])
        .trim_end_matches([' ', '\t', '\r', '\n'])
        .to_string()
}

fn update_value_bracket_depth(
    text: &str,
    depth: &mut usize,
    quote: &mut Option<char>,
    escaped: &mut bool,
) {
    for ch in text.chars() {
        if let Some(active_quote) = *quote {
            if *escaped {
                *escaped = false;
            } else if ch == '\\' && active_quote == '"' {
                *escaped = true;
            } else if ch == active_quote {
                *quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => *quote = Some(ch),
            '[' => *depth += 1,
            ']' => *depth = depth.saturating_sub(1),
            _ => {}
        }
    }
}

fn array_mutation_parts(name: &str) -> Option<(char, String)> {
    let kind = name.chars().next()?;
    if kind != '+' && kind != '-' {
        return None;
    }
    let base = name[1..].trim();
    if base.is_empty() {
        None
    } else {
        Some((kind, base.to_string()))
    }
}

fn direct_array_type_hint(scope: &SyntaxNode, base: &str) -> Option<Option<String>> {
    scope.children().find_map(|child| {
        if matches!(child.kind(), YtlKind::Field | YtlKind::ConstKeyword)
            && field_name(&child).as_deref() == Some(base)
        {
            let raw = raw_field_value(&child);
            let (type_hint, raw_value) = split_type_hint(&raw);
            let raw_value = raw_value.trim();
            (raw_value.starts_with('[') && raw_value.ends_with(']'))
                .then_some(type_hint)
                .or(Some(None))
        } else {
            None
        }
    })
}

fn split_type_hint(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim();
    if let Some(right) = trimmed.strip_prefix('>') {
        let right = right.trim();
        let mut parts = right.splitn(2, char::is_whitespace);
        let type_name = parts.next().unwrap_or("").trim();
        let value = parts.next().unwrap_or("").trim();
        return (
            (!type_name.is_empty()).then(|| type_name.to_string()),
            value.to_string(),
        );
    }
    (None, trimmed.to_string())
}

fn is_quoted(value: &str) -> bool {
    value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
}

fn strip_quotes(value: &str) -> &str {
    if is_quoted(value) {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn unquote_string(value: &str) -> String {
    if is_quoted(value) {
        normalize_multiline_string(&value[1..value.len() - 1])
    } else {
        value.to_string()
    }
}

fn regex_literal_pattern(value: &str) -> Option<&str> {
    value.strip_prefix("y'")?.strip_suffix('\'')
}

fn unquote_regex(value: &str) -> String {
    regex_literal_pattern(value)
        .map(str::to_string)
        .unwrap_or_else(|| unquote_string(value))
}

fn normalize_multiline_string(value: &str) -> String {
    let normalized = value.replace("\r\n", "\n").replace('\r', "\n");
    if !normalized.contains('\n') {
        return normalized;
    }

    let mut lines: Vec<&str> = normalized.split('\n').collect();
    if lines
        .first()
        .is_some_and(|line| line.trim_matches([' ', '\t']).is_empty())
    {
        lines.remove(0);
    }
    if lines
        .last()
        .is_some_and(|line| line.trim_matches([' ', '\t']).is_empty())
    {
        lines.pop();
    }

    let indent = lines
        .iter()
        .filter(|line| !line.trim_matches([' ', '\t']).is_empty())
        .map(|line| leading_whitespace(line))
        .reduce(common_prefix)
        .unwrap_or("");

    lines
        .into_iter()
        .map(|line| {
            if line.trim_matches([' ', '\t']).is_empty() {
                String::new()
            } else {
                line.strip_prefix(indent).unwrap_or(line).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn leading_whitespace(line: &str) -> &str {
    let whitespace_len = line.len() - line.trim_start_matches([' ', '\t']).len();
    &line[..whitespace_len]
}

fn common_prefix<'a>(left: &'a str, right: &str) -> &'a str {
    let mut length = 0usize;
    for (left_char, right_char) in left.chars().zip(right.chars()) {
        if left_char != right_char {
            break;
        }
        length += left_char.len_utf8();
    }
    &left[..length]
}

fn direct_block_name(block: &SyntaxNode) -> Option<String> {
    block
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::BlockName)
        .map(|token| token.text().trim().to_string())
        .find(|name| !name.is_empty())
}

fn block_parents(block: &SyntaxNode) -> Vec<(String, TextRange)> {
    let Some(parents) = block
        .children()
        .find(|child| child.kind() == YtlKind::BlockParents)
    else {
        return Vec::new();
    };
    parents
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::BlockName)
        .map(|token| (token.text().trim().to_string(), token.text_range()))
        .filter(|(name, _)| !name.is_empty())
        .collect()
}

fn realm_name(realm: &SyntaxNode) -> Option<String> {
    let names: Vec<String> = realm
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::BlockName)
        .map(|token| token.text().trim().to_string())
        .filter(|name| !name.is_empty())
        .collect();
    names
        .into_iter()
        .find(|name| !name.eq_ignore_ascii_case("realm"))
        .map(|name| strip_quotes(&name).to_string())
}

fn block_path(block: &SyntaxNode) -> String {
    let mut names = Vec::new();
    let mut current = Some(block.clone());
    while let Some(node) = current {
        if node.kind() == YtlKind::Block
            && let Some(name) = direct_block_name(&node)
        {
            names.push(name);
        }
        current = node.parent();
    }
    names.reverse();
    names.join(".")
}

fn is_network_literal(raw: &str) -> bool {
    if raw.contains('/') {
        return raw.split_once('/').is_some_and(|(ip, prefix)| {
            Ipv4Addr::from_str(ip).is_ok() && prefix.parse::<u8>().is_ok()
                || Ipv6Addr::from_str(ip).is_ok() && prefix.parse::<u8>().is_ok()
        });
    }
    if Ipv4Addr::from_str(raw).is_ok() || Ipv6Addr::from_str(raw).is_ok() {
        return true;
    }
    if look_like_mac(raw) || look_like_uuid(raw) {
        return true;
    }
    if let Some((ip, port)) = raw.split_once(':')
        && !ip.is_empty()
        && port.parse::<u16>().is_ok()
        && Ipv4Addr::from_str(ip).is_ok()
    {
        return true;
    }
    if let Some((ip, port)) = raw.strip_prefix('[').and_then(|rest| rest.split_once("]:"))
        && Ipv6Addr::from_str(ip).is_ok()
        && port.parse::<u16>().is_ok()
    {
        return true;
    }
    false
}

fn look_like_mac(raw: &str) -> bool {
    let parts: Vec<&str> = raw.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|part| part.len() == 2 && part.chars().all(|c| c.is_ascii_hexdigit()))
}

fn look_like_uuid(raw: &str) -> bool {
    let parts: Vec<&str> = raw.split('-').collect();
    let expected = [8usize, 4, 4, 4, 12];
    parts.len() == expected.len()
        && parts.iter().zip(expected).all(|(part, length)| {
            part.len() == length && part.chars().all(|c| c.is_ascii_hexdigit())
        })
}
