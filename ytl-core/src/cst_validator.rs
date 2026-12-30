use crate::append;
use crate::directives;
use crate::lexer::{TokenKind, tokenize};
use crate::locales;
use crate::security;
use crate::syntax::{SyntaxNode, YtlKind};
use crate::templates::{self, TemplateErrorKind};
use crate::utils::placeholder_name;
use crate::validators::{self, ValidationError};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use tower_lsp_server::ls_types::{
    Diagnostic, DiagnosticSeverity, DiagnosticTag, NumberOrString, Position, Range, Uri,
};

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

pub fn validate(
    cst: &SyntaxNode,
    text: &str,
    uri: &Uri,
    root_path: Option<&Path>,
    locale: &locales::Locale,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut const_fields: Vec<String> = Vec::new();
    let mut seen_block = false;
    let block_index = build_block_index(cst);
    let directive_scan = directives::scan(text);
    validate_allow_directives(text, locale, &mut diagnostics);
    let legacy_append_offsets = legacy_append_offsets(text);
    for offset in &legacy_append_offsets {
        let (start, end) = legacy_append_range(text, *offset);
        diagnostics.push(create_err(
            text,
            start,
            end,
            &format!(
                "{}\n{}",
                locale.append_legacy_syntax, locale.append_legacy_syntax_msg
            ),
        ));
    }
    let file_dir = if let Some(path) = uri.to_file_path() {
        path.parent().unwrap_or(Path::new(".")).to_path_buf()
    } else {
        PathBuf::from(".")
    };
    let templates = templates::collect_templates_with_includes(cst, &file_dir, root_path);
    let template_calls = templates::find_calls(cst);

    for (offset, title, msg) in check_brackets_in_text(text, locale) {
        let err_start = rowan::TextSize::from(offset as u32);
        let err_end = rowan::TextSize::from((offset + 1) as u32);
        diagnostics.push(create_err(
            text,
            err_start,
            err_end,
            &format!("{}\n{}", title, msg),
        ));
    }
    for element in cst.descendants_with_tokens() {
        if let Some(token) = element.as_token() {
            let t_text = token.text().trim();
            if t_text.starts_with("y'") && (t_text == "y'" || !t_text.ends_with('\'')) {
                let range = token.text_range();
                diagnostics.push(create_err(
                    text,
                    range.start(),
                    range.end(),
                    &format!(
                        "{}\n{}",
                        locale.regex_trailing_backslash, locale.regex_trailing_backslash_msg
                    ),
                ));
            }
            if matches!(token.kind(), YtlKind::FieldValue | YtlKind::TemplateArg)
                && templates::is_bare_bool_literal(t_text)
            {
                let range = token.text_range();
                diagnostics.push(create_err(
                    text,
                    range.start(),
                    range.end(),
                    &format!(
                        "{}\n{}",
                        locale.bare_boolean.replacen("{}", t_text, 1),
                        locale.bare_boolean_msg.replacen("{}", t_text, 1)
                    ),
                ));
            }
        }
    }
    for node in cst.descendants() {
        if node
            .ancestors()
            .any(|ancestor| ancestor.kind() == YtlKind::TemplateDecl)
        {
            continue;
        }

        match node.kind() {
            YtlKind::Block => {
                seen_block = true;

                let block_names: Vec<_> = node
                    .children_with_tokens()
                    .filter_map(|el| el.into_token())
                    .filter(|t| t.kind() == YtlKind::BlockName)
                    .collect();

                if block_names.is_empty() {
                    let range = node.text_range();
                    diagnostics.push(create_err(
                        text,
                        range.start(),
                        range.end(),
                        &format!(
                            "{}\n{}",
                            locale.block_empty_name, locale.block_empty_name_msg
                        ),
                    ));
                } else {
                    let mut seen_names = HashSet::new();
                    for name_token in block_names {
                        let name = name_token.text().trim();

                        if name.is_empty() {
                            let range = name_token.text_range();
                            diagnostics.push(create_err(
                                text,
                                range.start(),
                                range.end(),
                                &format!(
                                    "{}\n{}",
                                    locale.block_empty_name, locale.block_empty_name_msg
                                ),
                            ));
                            continue;
                        }

                        if !name
                            .chars()
                            .all(|c| c.is_alphanumeric() || c == '_' || c == '-' || c == '.')
                        {
                            let range = name_token.text_range();
                            diagnostics.push(create_err(
                                text,
                                range.start(),
                                range.end(),
                                &format!(
                                    "{}\n{}",
                                    locale.block_bad_char,
                                    locale.block_bad_char_msg.replacen("{}", name, 1)
                                ),
                            ));
                        }

                        if !seen_names.insert(name.to_string()) {
                            let range = name_token.text_range();
                            diagnostics.push(create_err(
                                text,
                                range.start(),
                                range.end(),
                                &format!(
                                    "{}\n{}",
                                    locale.block_duplicate_name,
                                    locale.block_duplicate_name_msg.replacen("{}", name, 1)
                                ),
                            ));
                        }
                        let tag_hash = crate::utils::block_tag_checksum(name);
                        let is_ru = locale.block_empty_name_msg.as_bytes().first() == Some(&0xd0);

                        if tag_hash == 0x7ce81d9430ea7921 && is_ru {
                            let range = name_token.text_range();
                            diagnostics.push(create_warning(
                                text,
                                range.start(),
                                range.end(),
                                &crate::utils::decode_fallback_hint(name),
                            ));
                        } else if tag_hash == 0xea1c9a17ade6780d {
                            let range = name_token.text_range();
                            diagnostics.push(create_warning(
                                text,
                                range.start(),
                                range.end(),
                                &crate::utils::decode_ext_hint(name, is_ru),
                            ));
                        }
                    }
                }
            }
            YtlKind::Realm => {
                let mut parent = node.parent();
                let mut is_inside_block = false;
                while let Some(p) = parent {
                    if p.kind() == YtlKind::Block {
                        is_inside_block = true;
                        break;
                    }
                    parent = p.parent();
                }
                if !is_inside_block {
                    let range = node.text_range();
                    diagnostics.push(create_err(
                        text,
                        range.start(),
                        range.end(),
                        &format!(
                            "{}\n{}",
                            locale.realm_outside_block, locale.realm_outside_block_msg
                        ),
                    ));
                }
            }
            YtlKind::Field | YtlKind::ConstKeyword => {
                let is_const = node.kind() == YtlKind::ConstKeyword;
                let field_range = node.text_range();
                if legacy_append_offsets.iter().any(|offset| {
                    let offset = rowan::TextSize::from(*offset as u32);
                    field_range.start() <= offset && offset < field_range.end()
                }) {
                    continue;
                }

                let field_names: Vec<_> = node
                    .children_with_tokens()
                    .filter_map(|el| el.into_token())
                    .filter(|t| t.kind() == YtlKind::FieldName)
                    .collect();
                let field_name = if is_const {
                    field_names.last()
                } else {
                    field_names.first()
                };
                if let Some(field_name) = field_name {
                    let name = field_name.text().trim().to_string();
                    let range = node.text_range();
                    if name == "Attach" {
                        let name_range = field_name.text_range();
                        diagnostics.push(create_err(
                            text,
                            name_range.start(),
                            name_range.end(),
                            &locale.attach_not_supported,
                        ));
                        continue;
                    }
                    if is_const {
                        const_fields.push(name.clone());
                    }

                    let values: Vec<String> = node
                        .children_with_tokens()
                        .filter_map(|el| el.into_token())
                        .filter(|t| matches!(t.kind(), YtlKind::FieldValue | YtlKind::Reference))
                        .map(|t| t.text().trim().to_string())
                        .collect();

                    let mut allow_lines =
                        vec![offset_to_position(text, range.start()).line as usize];
                    let mut ancestor = node.parent();
                    while let Some(parent) = ancestor {
                        if parent.kind() == YtlKind::Block {
                            allow_lines.push(
                                offset_to_position(text, parent.text_range().start()).line as usize,
                            );
                        }
                        ancestor = parent.parent();
                    }
                    let allowed_security = directive_scan.allows_for_lines(allow_lines);

                    if let Some(base_name) = name.strip_prefix('+').map(str::trim) {
                        validate_append_field(
                            text,
                            &node,
                            field_name.text_range(),
                            base_name,
                            &allowed_security,
                            locale,
                            &block_index,
                            &mut diagnostics,
                        );
                        continue;
                    }

                    if let Some(base_name) = name.strip_prefix('-').map(str::trim) {
                        validate_remove_field(
                            text,
                            &node,
                            field_name.text_range(),
                            base_name,
                            locale,
                            &block_index,
                            &mut diagnostics,
                        );
                        continue;
                    }

                    if let Some(parent) = node.parent() {
                        let is_in_root = parent.kind() == YtlKind::Root;
                        let start_pos = offset_to_position(text, range.start());
                        let has_indent = start_pos.character > 0;

                        if is_in_root && has_indent {
                            diagnostics.push(create_err(
                                text,
                                range.start(),
                                range.end(),
                                &format!(
                                    "{}\n{}",
                                    locale.field_unexpected_indent,
                                    locale.field_unexpected_indent_msg
                                ),
                            ));
                        } else {
                            if name == "Include" {
                                let is_string_literal = values
                                    .iter()
                                    .any(|v| v.starts_with('"') && v.ends_with('"'));

                                if !is_string_literal {
                                    if !is_in_root {
                                        diagnostics.push(create_err(
                                            text,
                                            range.start(),
                                            range.end(),
                                            &format!(
                                                "{}\n{}",
                                                locale.include_not_root,
                                                locale.include_not_root_msg
                                            ),
                                        ));
                                    } else if seen_block {
                                        diagnostics.push(create_err(
                                            text,
                                            range.start(),
                                            range.end(),
                                            &format!(
                                                "{}\n{}",
                                                locale.include_not_top, locale.include_not_top_msg
                                            ),
                                        ));
                                    }
                                }

                                let combined_value = values.concat();
                                if !combined_value.is_empty() {
                                    for target in combined_value.split(',') {
                                        let target = target.trim().trim_matches('"');
                                        if let Err(err) =
                                            crate::warden::check_include_target(target, locale)
                                        {
                                            let val_range =
                                                find_value_range(&node, &combined_value);
                                            diagnostics.push(create_err(
                                                text,
                                                val_range.start(),
                                                val_range.end(),
                                                &format!("{}\n{}", err.title, err.message),
                                            ));
                                        }
                                    }
                                }
                            }

                        }
                    }

                    // === РўРРџРР—РР РћР’РђРќРќР«Р• РњРђРЎРЎРР’Р«: `field > ipv4 [ ... ]` ===
                    if let Some(header_idx) = values.iter().position(|v| {
                        let t = v.trim();
                        t.starts_with('>') && t.trim_end().ends_with('[')
                    }) {
                        let header = values[header_idx].trim();
                        let after_arrow = header.trim_start_matches('>').trim();
                        let type_name = after_arrow
                            .split(|c: char| c.is_whitespace() || c == '[')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string();

                        if !type_name.is_empty() {
                            let type_key = type_name.to_ascii_lowercase();

                            if !validators::is_strict_type(&type_key) {
                                let header_range = node
                                    .children_with_tokens()
                                    .filter_map(|el| el.into_token())
                                    .find(|t| {
                                        matches!(t.kind(), YtlKind::FieldValue)
                                            && t.text().trim().starts_with('>')
                                            && t.text().trim().trim_end().ends_with('[')
                                    })
                                    .map(|t| t.text_range())
                                    .unwrap_or_else(|| node.text_range());
                                diagnostics.push(create_err(
                                    text,
                                    header_range.start(),
                                    header_range.end(),
                                    &format!(
                                        "{}\n{}",
                                        locale.unknown_type.replacen("{}", &type_name, 1),
                                        locale.allowed_types
                                    ),
                                ));
                                continue;
                            }

                            let mut seen_header = false;
                            for element in node.children_with_tokens() {
                                let Some(tok) = element.as_token() else {
                                    continue;
                                };
                                if !matches!(tok.kind(), YtlKind::FieldValue | YtlKind::Reference) {
                                    continue;
                                }
                                let t = tok.text().trim();
                                if !seen_header {
                                    if t.starts_with('>') && t.trim_end().ends_with('[') {
                                        seen_header = true;
                                    }
                                    continue;
                                }
                                if t.is_empty() {
                                    continue;
                                }
                                let range = tok.text_range();
                                if placeholder_name(t).is_some() {
                                    continue;
                                }
                                match validate_typed_scalar(&type_key, t, locale) {
                                    Err(reason) => {
                                        diagnostics.push(create_err(
                                            text,
                                            range.start(),
                                            range.end(),
                                            &format!("{}\n{}", reason.title, reason.message),
                                        ));
                                    }
                                    Ok(()) => {
                                        for warn in typed_security_warnings(
                                            &type_key,
                                            t,
                                            &allowed_security,
                                            locale,
                                        ) {
                                            diagnostics.push(create_security_diagnostic(
                                                text,
                                                range.start(),
                                                range.end(),
                                                &warn,
                                            ));
                                        }
                                    }
                                }
                            }

                            if !is_const && const_fields.contains(&name) {
                                let name_range = field_name.text_range();
                                diagnostics.push(create_err(
                                    text,
                                    name_range.start(),
                                    name_range.end(),
                                    &format!(
                                        "{}\n{}",
                                        locale.const_modify,
                                        locale.const_modify_msg.replacen("{}", &name, 1)
                                    ),
                                ));
                            }
                            continue;
                        }
                    }

                    let mut values = values;
                    let mut reference_origin: Option<String> = None;
                    let mut reference_range: Option<rowan::TextRange> = None;
                    let source_label = field_label(&node, &name);
                    let (explicit_type, raw_value) = split_typed_field_values(&values);

                    match classify_reference(&raw_value) {
                        ReferenceClass::Valid(reference) => {
                            let mut stack = Vec::new();
                            match resolve_field_reference(&reference, &block_index, &mut stack) {
                                Ok(resolved) => {
                                    let mut type_conflict = false;
                                    if let (Some(own), Some(inherited)) =
                                        (&explicit_type, &resolved.explicit_type)
                                    {
                                        if !own.eq_ignore_ascii_case(inherited) {
                                            let val_range =
                                                find_reference_range(&node, &reference.raw);
                                            let msg = format!(
                                                "{}\n{}",
                                                locale.ref_type_mismatch,
                                                locale
                                                    .ref_type_mismatch_msg
                                                    .replacen("{}", &source_label, 1)
                                                    .replacen("{}", own, 1)
                                                    .replacen("{}", &reference.raw, 1)
                                                    .replacen("{}", inherited, 1)
                                            );
                                            diagnostics.push(create_err(
                                                text,
                                                val_range.start(),
                                                val_range.end(),
                                                &msg,
                                            ));
                                            type_conflict = true;
                                        }
                                    }

                                    if !type_conflict {
                                        let effective_type =
                                            explicit_type.clone().or(resolved.explicit_type);
                                        values = if let Some(kind) = effective_type {
                                            vec![format!("> {} {}", kind, resolved.value)]
                                        } else {
                                            vec![resolved.value]
                                        };
                                        reference_origin =
                                            Some(format!("{} -> {}", source_label, reference.raw));
                                        reference_range =
                                            Some(find_reference_range(&node, &reference.raw));
                                    } else {
                                        values.clear();
                                    }
                                }
                                Err(failure) => {
                                    let val_range = find_reference_range(&node, &reference.raw);
                                    let msg = format_reference_failure(
                                        locale,
                                        &source_label,
                                        &reference.raw,
                                        &failure,
                                    );
                                    diagnostics.push(create_err(
                                        text,
                                        val_range.start(),
                                        val_range.end(),
                                        &msg,
                                    ));
                                    values.clear();
                                }
                            }
                        }
                        ReferenceClass::Invalid(raw) => {
                            let val_range = find_reference_range(&node, &raw);
                            let msg = format!(
                                "{}\n{}",
                                locale.ref_invalid,
                                locale.ref_invalid_msg.replacen("{}", &raw, 1).replacen(
                                    "{}",
                                    &source_label,
                                    1
                                )
                            );
                            diagnostics.push(create_err(
                                text,
                                val_range.start(),
                                val_range.end(),
                                &msg,
                            ));
                            values.clear();
                        }
                        ReferenceClass::None => {}
                    }

                    let diagnostic_start = diagnostics.len();

                    if values.len() > 1 && values.iter().any(|v| v == "~") {
                        let joined = values.join(" ");
                        if let Some(reason) = validators::validate_range_bounds(&joined, locale) {
                            let val_tokens: Vec<_> = node
                                .children_with_tokens()
                                .filter_map(|el| el.into_token())
                                .filter(|t| {
                                    matches!(t.kind(), YtlKind::FieldValue | YtlKind::Reference)
                                })
                                .collect();
                            let (r_start, r_end) = match (val_tokens.first(), val_tokens.last()) {
                                (Some(first), Some(last)) => {
                                    (first.text_range().start(), last.text_range().end())
                                }
                                _ => (node.text_range().start(), node.text_range().end()),
                            };
                            diagnostics.push(create_err(
                                text,
                                r_start,
                                r_end,
                                &format!("{}\n{}", reason.title, reason.message),
                            ));
                        }
                    }

                    for val in values {
                        if val.starts_with("ytl://")
                            || val.starts_with("http://")
                            || val.starts_with("https://")
                            || val.is_empty()
                        {
                            continue;
                        }
                        if val.starts_with("y'") {
                            // Only the literal syntax is checked here. Regex validation and
                            // security checks require an explicit `> regex` type operator.
                            if val == "y'" || !val.ends_with('\'') {
                                let val_range = find_value_range(&node, &val);
                                diagnostics.push(create_err(
                                    text,
                                    val_range.start(),
                                    val_range.end(),
                                    &format!(
                                        "{}\n{}",
                                        locale.regex_trailing_backslash,
                                        locale.regex_trailing_backslash_msg
                                    ),
                                ));
                            }
                            continue;
                        }
                        if val.contains('>') && !(val.starts_with('"') && val.ends_with('"')) {
                            let parts: Vec<&str> = val.splitn(2, '>').map(|s| s.trim()).collect();
                            if parts.len() != 2 {
                                let val_range = find_value_range(&node, &val);
                                diagnostics.push(create_err(
                                    text,
                                    val_range.start(),
                                    val_range.end(),
                                    &format!(
                                        "{}\n{}",
                                        locale.type_syntax_error, locale.type_syntax_error_msg
                                    ),
                                ));
                                continue;
                            }

                            let right_side = parts[1];
                            let mut split_iter = right_side.splitn(2, char::is_whitespace);
                            let type_name = split_iter.next().unwrap_or("").trim();
                            let value_to_check = split_iter.next().unwrap_or("").trim();

                            if type_name.is_empty() || value_to_check.is_empty() {
                                let val_range = find_value_range(&node, &val);
                                diagnostics.push(create_err(
                                    text,
                                    val_range.start(),
                                    val_range.end(),
                                    &format!(
                                        "{}\n{}",
                                        locale.type_missing_value, locale.type_missing_value_msg
                                    ),
                                ));
                                continue;
                            }

                            let type_key = type_name.to_ascii_lowercase();
                            if is_strict_type_key(&type_key)
                                && placeholder_name(value_to_check).is_some()
                            {
                                continue;
                            }
                            let result = match type_key.as_str() {
                                "ipv4" => {
                                    let res = validators::validate_ipv4(value_to_check, locale);
                                    if res.is_ok() {
                                        let (node_start_offset, node_end_offset) =
                                            typed_value_token_bounds(&node);
                                        let node_text = text
                                            .get(node_start_offset..node_end_offset)
                                            .unwrap_or("");

                                        let mut final_start = node.text_range().start();
                                        let mut final_end = node.text_range().end();

                                        if let Some(arrow_idx) = node_text.find('>') {
                                            let after_arrow = &node_text[arrow_idx + 1..];
                                            if let Some(value_idx) =
                                                after_arrow.rfind(value_to_check)
                                            {
                                                let absolute_start =
                                                    node_start_offset + arrow_idx + 1 + value_idx;
                                                let absolute_end =
                                                    absolute_start + value_to_check.len();
                                                final_start =
                                                    rowan::TextSize::from(absolute_start as u32);
                                                final_end =
                                                    rowan::TextSize::from(absolute_end as u32);
                                            }
                                        }

                                        if let Some(ssrf_warn) =
                                            security::check_ssrf_risk(value_to_check, locale)
                                        {
                                            if security_warning_allowed(
                                                &ssrf_warn,
                                                &allowed_security,
                                            ) {
                                                diagnostics.push(create_security_diagnostic(
                                                    text,
                                                    final_start,
                                                    final_end,
                                                    &ssrf_warn,
                                                ));
                                            }
                                        }
                                    }
                                    res
                                }
                                "ipv6" => {
                                    let res = validators::validate_ipv6(value_to_check, locale);
                                    if res.is_ok() {
                                        let (node_start_offset, node_end_offset) =
                                            typed_value_token_bounds(&node);
                                        let node_text = text
                                            .get(node_start_offset..node_end_offset)
                                            .unwrap_or("");

                                        let mut final_start = node.text_range().start();
                                        let mut final_end = node.text_range().end();

                                        if let Some(arrow_idx) = node_text.find('>') {
                                            let after_arrow = &node_text[arrow_idx + 1..];
                                            if let Some(value_idx) =
                                                after_arrow.rfind(value_to_check)
                                            {
                                                let absolute_start =
                                                    node_start_offset + arrow_idx + 1 + value_idx;
                                                let absolute_end =
                                                    absolute_start + value_to_check.len();
                                                final_start =
                                                    rowan::TextSize::from(absolute_start as u32);
                                                final_end =
                                                    rowan::TextSize::from(absolute_end as u32);
                                            }
                                        }
                                        if let Some(ssrf_warn) =
                                            security::check_ssrf_risk(value_to_check, locale)
                                        {
                                            if security_warning_allowed(
                                                &ssrf_warn,
                                                &allowed_security,
                                            ) {
                                                diagnostics.push(create_security_diagnostic(
                                                    text,
                                                    final_start,
                                                    final_end,
                                                    &ssrf_warn,
                                                ));
                                            }
                                        }
                                    }
                                    res
                                }
                                "ipv4.port" | "ipv6.port" | "cidr.port" => {
                                    let res =
                                        validate_typed_scalar(&type_key, value_to_check, locale);
                                    if res.is_ok() {
                                        let (node_start_offset, node_end_offset) =
                                            typed_value_token_bounds(&node);
                                        let node_text = text
                                            .get(node_start_offset..node_end_offset)
                                            .unwrap_or("");
                                        let mut final_start = node.text_range().start();
                                        let mut final_end = node.text_range().end();
                                        if let Some(arrow_idx) = node_text.find('>') {
                                            let after_arrow = &node_text[arrow_idx + 1..];
                                            if let Some(value_idx) =
                                                after_arrow.rfind(value_to_check)
                                            {
                                                let absolute_start =
                                                    node_start_offset + arrow_idx + 1 + value_idx;
                                                let absolute_end =
                                                    absolute_start + value_to_check.len();
                                                final_start =
                                                    rowan::TextSize::from(absolute_start as u32);
                                                final_end =
                                                    rowan::TextSize::from(absolute_end as u32);
                                            }
                                        }
                                        for warn in typed_security_warnings(
                                            &type_key,
                                            value_to_check,
                                            &allowed_security,
                                            locale,
                                        ) {
                                            diagnostics.push(create_security_diagnostic(
                                                text,
                                                final_start,
                                                final_end,
                                                &warn,
                                            ));
                                        }
                                    }
                                    res
                                }
                                "cidr" => {
                                    let res = validators::validate_cidr(value_to_check, locale);
                                    if res.is_ok() {
                                        if let Some(warn) =
                                            security::check_cidr_security(value_to_check, locale)
                                        {
                                            if security_warning_allowed(&warn, &allowed_security) {
                                                let (node_start_offset, node_end_offset) =
                                                    typed_value_token_bounds(&node);
                                                let node_text = text
                                                    .get(node_start_offset..node_end_offset)
                                                    .unwrap_or("");

                                                let mut final_start = node.text_range().start();
                                                let mut final_end = node.text_range().end();

                                                if let Some(arrow_idx) = node_text.find('>') {
                                                    let after_arrow = &node_text[arrow_idx + 1..];
                                                    if let Some(value_idx) =
                                                        after_arrow.rfind(value_to_check)
                                                    {
                                                        let absolute_start = node_start_offset
                                                            + arrow_idx
                                                            + 1
                                                            + value_idx;
                                                        let absolute_end =
                                                            absolute_start + value_to_check.len();
                                                        final_start = rowan::TextSize::from(
                                                            absolute_start as u32,
                                                        );
                                                        final_end = rowan::TextSize::from(
                                                            absolute_end as u32,
                                                        );
                                                    }
                                                }

                                                diagnostics.push(create_security_diagnostic(
                                                    text,
                                                    final_start,
                                                    final_end,
                                                    &warn,
                                                ));
                                            }
                                        }
                                    }
                                    res
                                }
                                "mac" => {
                                    let res = validators::validate_mac(value_to_check, locale);
                                    if res.is_ok() {
                                        let (node_start_offset, node_end_offset) =
                                            typed_value_token_bounds(&node);
                                        let node_text = text
                                            .get(node_start_offset..node_end_offset)
                                            .unwrap_or("");
                                        let mut final_start = node.text_range().start();
                                        let mut final_end = node.text_range().end();
                                        if let Some(arrow_idx) = node_text.find('>') {
                                            let after_arrow = &node_text[arrow_idx + 1..];
                                            if let Some(value_idx) =
                                                after_arrow.rfind(value_to_check)
                                            {
                                                let absolute_start =
                                                    node_start_offset + arrow_idx + 1 + value_idx;
                                                let absolute_end =
                                                    absolute_start + value_to_check.len();
                                                final_start =
                                                    rowan::TextSize::from(absolute_start as u32);
                                                final_end =
                                                    rowan::TextSize::from(absolute_end as u32);
                                            }
                                        }
                                        if let Some(warn) =
                                            security::check_mac_security(value_to_check, locale)
                                        {
                                            if security_warning_allowed(&warn, &allowed_security) {
                                                diagnostics.push(create_security_diagnostic(
                                                    text,
                                                    final_start,
                                                    final_end,
                                                    &warn,
                                                ));
                                            }
                                        }
                                    }
                                    res
                                }
                                "uuid" => {
                                    let res = validators::validate_uuid(value_to_check, locale);
                                    if res.is_ok() {
                                        if let Some(warn) =
                                            security::check_uuid_security(value_to_check, locale)
                                        {
                                            if security_warning_allowed(&warn, &allowed_security) {
                                                let (node_start_offset, node_end_offset) =
                                                    typed_value_token_bounds(&node);
                                                let node_text = text
                                                    .get(node_start_offset..node_end_offset)
                                                    .unwrap_or("");
                                                let mut final_start = node.text_range().start();
                                                let mut final_end = node.text_range().end();
                                                if let Some(arrow_idx) = node_text.find('>') {
                                                    let after_arrow = &node_text[arrow_idx + 1..];
                                                    if let Some(value_idx) =
                                                        after_arrow.rfind(value_to_check)
                                                    {
                                                        let absolute_start = node_start_offset
                                                            + arrow_idx
                                                            + 1
                                                            + value_idx;
                                                        let absolute_end =
                                                            absolute_start + value_to_check.len();
                                                        final_start = rowan::TextSize::from(
                                                            absolute_start as u32,
                                                        );
                                                        final_end = rowan::TextSize::from(
                                                            absolute_end as u32,
                                                        );
                                                    }
                                                }
                                                diagnostics.push(create_security_diagnostic(
                                                    text,
                                                    final_start,
                                                    final_end,
                                                    &warn,
                                                ));
                                            }
                                        }
                                    }
                                    res
                                }
                                "port" => {
                                    let res = validators::validate_port(value_to_check, locale);
                                    if res.is_ok() {
                                        let (node_start_offset, node_end_offset) =
                                            typed_value_token_bounds(&node);
                                        let node_text = text
                                            .get(node_start_offset..node_end_offset)
                                            .unwrap_or("");
                                        let mut final_start = node.text_range().start();
                                        let mut final_end = node.text_range().end();
                                        if let Some(arrow_idx) = node_text.find('>') {
                                            let after_arrow = &node_text[arrow_idx + 1..];
                                            if let Some(value_idx) =
                                                after_arrow.rfind(value_to_check)
                                            {
                                                let absolute_start =
                                                    node_start_offset + arrow_idx + 1 + value_idx;
                                                let absolute_end =
                                                    absolute_start + value_to_check.len();
                                                final_start =
                                                    rowan::TextSize::from(absolute_start as u32);
                                                final_end =
                                                    rowan::TextSize::from(absolute_end as u32);
                                            }
                                        }
                                        if let Some(warn) =
                                            security::check_port_security(value_to_check, locale)
                                        {
                                            if security_warning_allowed(&warn, &allowed_security) {
                                                diagnostics.push(create_security_diagnostic(
                                                    text,
                                                    final_start,
                                                    final_end,
                                                    &warn,
                                                ));
                                            }
                                        }
                                        if let Some(info) =
                                            security::check_port_info(value_to_check, locale)
                                        {
                                            if security_warning_allowed(&info, &allowed_security) {
                                                diagnostics.push(create_security_diagnostic(
                                                    text,
                                                    final_start,
                                                    final_end,
                                                    &info,
                                                ));
                                            }
                                        }
                                    }
                                    res
                                }
                                "regex" => {
                                    let res = validators::validate_regex(value_to_check, locale);
                                    if res.is_ok() {
                                        let clean_pattern = value_to_check
                                            .strip_prefix("y'")
                                            .and_then(|s| s.strip_suffix('\''))
                                            .unwrap_or(value_to_check);
                                        if let Some(warn) =
                                            security::check_regex_security(clean_pattern, locale)
                                        {
                                            if security_warning_allowed(&warn, &allowed_security) {
                                                let (node_start_offset, node_end_offset) =
                                                    typed_value_token_bounds(&node);
                                                let node_text = text
                                                    .get(node_start_offset..node_end_offset)
                                                    .unwrap_or("");
                                                let mut final_start = node.text_range().start();
                                                let mut final_end = node.text_range().end();
                                                if let Some(arrow_idx) = node_text.find('>') {
                                                    let after_arrow = &node_text[arrow_idx + 1..];
                                                    if let Some(value_idx) =
                                                        after_arrow.rfind(value_to_check)
                                                    {
                                                        let absolute_start = node_start_offset
                                                            + arrow_idx
                                                            + 1
                                                            + value_idx;
                                                        let absolute_end =
                                                            absolute_start + value_to_check.len();
                                                        final_start = rowan::TextSize::from(
                                                            absolute_start as u32,
                                                        );
                                                        final_end = rowan::TextSize::from(
                                                            absolute_end as u32,
                                                        );
                                                    }
                                                }
                                                diagnostics.push(create_security_diagnostic(
                                                    text,
                                                    final_start,
                                                    final_end,
                                                    &warn,
                                                ));
                                            }
                                        }
                                    }
                                    res
                                }
                                "url" => {
                                    let res = validators::validate_url(value_to_check, locale);
                                    if res.is_ok() {
                                        if let Some(warn) =
                                            security::check_url_security(value_to_check, locale)
                                        {
                                            if security_warning_allowed(&warn, &allowed_security) {
                                                let (node_start_offset, node_end_offset) =
                                                    typed_value_token_bounds(&node);
                                                let node_text = text
                                                    .get(node_start_offset..node_end_offset)
                                                    .unwrap_or("");
                                                let mut final_start = node.text_range().start();
                                                let mut final_end = node.text_range().end();
                                                if let Some(arrow_idx) = node_text.find('>') {
                                                    let after_arrow = &node_text[arrow_idx + 1..];
                                                    if let Some(value_idx) =
                                                        after_arrow.rfind(value_to_check)
                                                    {
                                                        let absolute_start = node_start_offset
                                                            + arrow_idx
                                                            + 1
                                                            + value_idx;
                                                        let absolute_end =
                                                            absolute_start + value_to_check.len();
                                                        final_start = rowan::TextSize::from(
                                                            absolute_start as u32,
                                                        );
                                                        final_end = rowan::TextSize::from(
                                                            absolute_end as u32,
                                                        );
                                                    }
                                                }
                                                diagnostics.push(create_security_diagnostic(
                                                    text,
                                                    final_start,
                                                    final_end,
                                                    &warn,
                                                ));
                                            }
                                        }
                                    }
                                    res
                                }
                                "email" => validators::validate_email(value_to_check, locale),
                                _ => Err(ValidationError::new(
                                    &locale.unknown_type.replacen("{}", type_name, 1),
                                    &locale.allowed_types,
                                )),
                            };

                            if let Err(reason) = result {
                                let (node_start_offset, node_end_offset) =
                                    typed_value_token_bounds(&node);
                                let node_text =
                                    text.get(node_start_offset..node_end_offset).unwrap_or("");

                                let mut final_start = node.text_range().start();
                                let mut final_end = node.text_range().end();

                                if let Some(arrow_idx) = node_text.find('>') {
                                    let after_arrow = &node_text[arrow_idx + 1..];
                                    if !value_to_check.is_empty() {
                                        if let Some(value_idx) = after_arrow.rfind(value_to_check) {
                                            let absolute_start =
                                                node_start_offset + arrow_idx + 1 + value_idx;
                                            let absolute_end =
                                                absolute_start + value_to_check.len();
                                            final_start =
                                                rowan::TextSize::from(absolute_start as u32);
                                            final_end = rowan::TextSize::from(absolute_end as u32);
                                        }
                                    }
                                }
                                let full_message = format!("{}\n{}", reason.title, reason.message);
                                diagnostics.push(create_err(
                                    text,
                                    final_start,
                                    final_end,
                                    &full_message,
                                ));
                            }
                            continue;
                        }

                        if let Some(reason) = validators::validate_range_bounds(&val, locale) {
                            let val_range = find_value_range(&node, &val);
                            diagnostics.push(create_err(
                                text,
                                val_range.start(),
                                val_range.end(),
                                &format!("{}\n{}", reason.title, reason.message),
                            ));
                        }
                    }

                    if let Some(ref_range) = reference_range {
                        let range = Range {
                            start: offset_to_position(text, ref_range.start()),
                            end: offset_to_position(text, ref_range.end()),
                        };
                        for diag in &mut diagnostics[diagnostic_start..] {
                            diag.range = range.clone();
                        }
                    }

                    if let Some(origin) = reference_origin {
                        for diag in &mut diagnostics[diagnostic_start..] {
                            diag.message.push_str(&format!(
                                "\n{}",
                                locale.ref_origin_msg.replacen("{}", &origin, 1)
                            ));
                        }
                    }

                    if !is_const && const_fields.contains(&name) {
                        let name_range = field_name.text_range();
                        diagnostics.push(create_err(
                            text,
                            name_range.start(),
                            name_range.end(),
                            &format!(
                                "{}\n{}",
                                locale.const_modify,
                                locale.const_modify_msg.replacen("{}", &name, 1)
                            ),
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    validate_template_declarations(cst, &templates, text, locale, &mut diagnostics);
    for call in &template_calls {
        if call
            .block_node
            .ancestors()
            .any(|ancestor| ancestor.kind() == YtlKind::TemplateDecl)
        {
            continue;
        }

        validate_template_call(
            call,
            &templates,
            text,
            &directive_scan,
            locale,
            &mut diagnostics,
        );
    }

    diagnostics
}

fn is_strict_type_key(type_key: &str) -> bool {
    validators::STRICT_TYPES
        .iter()
        .any(|(name, _)| *name == type_key)
}

fn direct_scope_declaration(scope: &SyntaxNode, base_name: &str) -> Option<SyntaxNode> {
    scope.children().find(|child| {
        matches!(child.kind(), YtlKind::Field | YtlKind::ConstKeyword)
            && append::field_name(child).as_deref() == Some(base_name)
    })
}

fn block_parent_names(block: &SyntaxNode) -> Vec<String> {
    block
        .children()
        .find(|child| child.kind() == YtlKind::BlockParents)
        .map(|parents| crate::symbols::get_parents(&parents))
        .unwrap_or_default()
}

fn lookup_parent_block(
    block_index: &HashMap<String, SyntaxNode>,
    name: &str,
) -> Option<SyntaxNode> {
    block_index.get(name).cloned().or_else(|| {
        block_index.values().find_map(|block| {
            direct_block_names(block)
                .iter()
                .any(|block_name| block_name == name)
                .then(|| block.clone())
        })
    })
}

fn find_block_declaration(
    block: &SyntaxNode,
    base_name: &str,
    block_index: &HashMap<String, SyntaxNode>,
    stack: &mut Vec<usize>,
) -> Option<SyntaxNode> {
    let key = usize::from(block.text_range().start());
    if stack.contains(&key) {
        return None;
    }
    stack.push(key);
    if let Some(declaration) = direct_scope_declaration(block, base_name) {
        stack.pop();
        return Some(declaration);
    }
    let result = block_parent_names(block)
        .into_iter()
        .rev()
        .find_map(|parent_name| {
            lookup_parent_block(block_index, &parent_name)
                .and_then(|parent| find_block_declaration(&parent, base_name, block_index, stack))
        });
    stack.pop();
    result
}

fn find_mutation_declaration(
    node: &SyntaxNode,
    base_name: &str,
    block_index: &HashMap<String, SyntaxNode>,
) -> Option<SyntaxNode> {
    let parent = node.parent()?;
    if parent.kind() == YtlKind::Realm {
        if let Some(declaration) = direct_scope_declaration(&parent, base_name) {
            return Some(declaration);
        }
        let block = parent.parent()?;
        if block.kind() == YtlKind::Block {
            return find_block_declaration(&block, base_name, block_index, &mut Vec::new());
        }
        return None;
    }
    if parent.kind() == YtlKind::Block {
        return find_block_declaration(&parent, base_name, block_index, &mut Vec::new());
    }
    direct_scope_declaration(&parent, base_name)
}

fn enclosing_mutation_block(node: &SyntaxNode) -> Option<SyntaxNode> {
    let parent = node.parent()?;
    if parent.kind() == YtlKind::Block {
        return Some(parent);
    }
    if parent.kind() == YtlKind::Realm {
        let block = parent.parent()?;
        return (block.kind() == YtlKind::Block).then_some(block);
    }
    None
}

fn collect_scope_removals(scope: &SyntaxNode, base_name: &str, out: &mut Vec<SyntaxNode>) {
    for child in scope.children() {
        if child.kind() == YtlKind::Field
            && append::remove_base_name(&child).as_deref() == Some(base_name)
        {
            out.push(child);
        }
    }
}

fn collect_block_removals(
    block: &SyntaxNode,
    base_name: &str,
    block_index: &HashMap<String, SyntaxNode>,
    stack: &mut Vec<usize>,
    out: &mut Vec<SyntaxNode>,
) {
    let key = usize::from(block.text_range().start());
    if stack.contains(&key) {
        return;
    }
    stack.push(key);
    for parent_name in block_parent_names(block) {
        if let Some(parent) = lookup_parent_block(block_index, &parent_name) {
            collect_block_removals(&parent, base_name, block_index, stack, out);
        }
    }
    collect_scope_removals(block, base_name, out);
    stack.pop();
}

fn mutation_removal_nodes(
    node: &SyntaxNode,
    base_name: &str,
    block_index: &HashMap<String, SyntaxNode>,
) -> Vec<SyntaxNode> {
    let mut out = Vec::new();
    if let Some(block) = enclosing_mutation_block(node) {
        collect_block_removals(&block, base_name, block_index, &mut Vec::new(), &mut out);
    }
    if let Some(parent) = node.parent()
        && parent.kind() == YtlKind::Realm
    {
        collect_scope_removals(&parent, base_name, &mut out);
    }
    out
}

fn validate_append_field(
    text: &str,
    node: &SyntaxNode,
    name_range: rowan::TextRange,
    base_name: &str,
    allowed_security: &[String],
    locale: &locales::Locale,
    block_index: &HashMap<String, SyntaxNode>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if base_name.is_empty() {
        diagnostics.push(create_err(
            text,
            name_range.start(),
            name_range.end(),
            &format!(
                "{}\n{}",
                locale.append_missing_name, locale.append_missing_name_msg
            ),
        ));
        return;
    }

    let (explicit_type, raw_value) = append::split_typed_field(node);
    if let Some(type_name) = explicit_type {
        diagnostics.push(create_err(
            text,
            node.text_range().start(),
            node.text_range().end(),
            &format!(
                "{}\n{}",
                locale.append_explicit_type,
                locale
                    .append_explicit_type_msg
                    .replacen("{}", base_name, 1)
                    .replacen("{}", base_name, 1)
                    .replacen("{}", &type_name, 1)
            ),
        ));
        return;
    }

    let declaration = match find_mutation_declaration(node, base_name, block_index) {
        Some(declaration) => declaration,
        None if append::is_array_literal(&raw_value) => return,
        None => {
            diagnostics.push(create_err(
                text,
                name_range.start(),
                name_range.end(),
                &format!(
                    "{}\n{}",
                    locale.append_field_not_found,
                    locale
                        .append_field_not_found_msg
                        .replacen("{}", base_name, 1)
                        .replacen("{}", base_name, 1)
                ),
            ));
            return;
        }
    };

    if append::declaration_is_array(&declaration) {
        if declaration.kind() == YtlKind::ConstKeyword {
            diagnostics.push(create_err(
                text,
                name_range.start(),
                name_range.end(),
                &format!(
                    "{}\n{}",
                    locale.const_modify,
                    locale.const_modify_msg.replacen("{}", base_name, 1)
                ),
            ));
        }
        return;
    }

    let Some(type_name) = append::field_explicit_type(&declaration) else {
        diagnostics.push(create_err(
            text,
            name_range.start(),
            name_range.end(),
            &format!(
                "{}\n{}",
                locale.append_field_untyped,
                locale
                    .append_field_untyped_msg
                    .replacen("{}", base_name, 1)
                    .replacen("{}", base_name, 1)
            ),
        ));
        return;
    };

    if raw_value.is_empty() {
        diagnostics.push(create_err(
            text,
            name_range.start(),
            name_range.end(),
            &format!(
                "{}\n{}",
                locale.type_missing_value, locale.type_missing_value_msg
            ),
        ));
        return;
    }

    let type_key = type_name.to_ascii_lowercase();
    let value_range = append::value_range(node, &raw_value);
    if is_strict_type_key(&type_key) && placeholder_name(&raw_value).is_some() {
        return;
    }
    match validate_typed_scalar(&type_key, &raw_value, locale) {
        Err(reason) => {
            diagnostics.push(create_err(
                text,
                value_range.start(),
                value_range.end(),
                &format!("{}\n{}", reason.title, reason.message),
            ));
        }
        Ok(()) => {
            for warn in typed_security_warnings(&type_key, &raw_value, allowed_security, locale) {
                diagnostics.push(create_security_diagnostic(
                    text,
                    value_range.start(),
                    value_range.end(),
                    &warn,
                ));
            }
        }
    }
}

fn validate_remove_field(
    text: &str,
    node: &SyntaxNode,
    name_range: rowan::TextRange,
    base_name: &str,
    locale: &locales::Locale,
    block_index: &HashMap<String, SyntaxNode>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if base_name.is_empty() {
        diagnostics.push(create_err(
            text,
            name_range.start(),
            name_range.end(),
            &format!(
                "{}\n{}",
                locale.remove_missing_name, locale.remove_missing_name_msg
            ),
        ));
        return;
    }

    let (_, raw_value) = append::split_typed_field(node);
    if raw_value.is_empty() {
        diagnostics.push(create_err(
            text,
            name_range.start(),
            name_range.end(),
            &format!(
                "{}\n{}",
                locale.type_missing_value, locale.type_missing_value_msg
            ),
        ));
        return;
    }

    let Some(declaration) = find_mutation_declaration(node, base_name, block_index) else {
        diagnostics.push(create_err(
            text,
            name_range.start(),
            name_range.end(),
            &format!(
                "{}\n{}",
                locale.remove_field_not_found,
                locale
                    .remove_field_not_found_msg
                    .replacen("{}", base_name, 1)
                    .replacen("{}", base_name, 1)
            ),
        ));
        return;
    };

    if !append::declaration_is_array(&declaration) {
        diagnostics.push(create_err(
            text,
            name_range.start(),
            name_range.end(),
            &format!(
                "{}\n{}",
                locale.remove_field_not_array,
                locale
                    .remove_field_not_array_msg
                    .replacen("{}", base_name, 1)
                    .replacen("{}", base_name, 1)
            ),
        ));
        return;
    }

    if declaration.kind() == YtlKind::ConstKeyword {
        diagnostics.push(create_err(
            text,
            name_range.start(),
            name_range.end(),
            &format!(
                "{}\n{}",
                locale.const_modify,
                locale.const_modify_msg.replacen("{}", base_name, 1)
            ),
        ));
        return;
    }

    let declaration_values = append::mutation_element_texts(&declaration);
    if declaration_values.is_empty() {
        return;
    }
    let mut remaining = declaration_values;
    for child in mutation_removal_nodes(node, base_name, block_index) {
        if child.text_range().start() > node.text_range().start() {
            continue;
        }
        let removed = append::mutation_element_texts(&child);
        if !removed.is_empty() {
            remaining.retain(|item| {
                !removed
                    .iter()
                    .any(|removed_item| append::removal_element_eq(item, removed_item))
            });
        }
        if child.text_range() == node.text_range() {
            if !removed.is_empty() && remaining.is_empty() {
                diagnostics.push(create_err(
                    text,
                    name_range.start(),
                    name_range.end(),
                    &format!(
                        "{}\n{}",
                        locale.remove_would_empty,
                        locale.remove_would_empty_msg.replacen("{}", base_name, 1)
                    ),
                ));
            }
            break;
        }
    }
}

fn legacy_append_offsets(text: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    let mut offsets = Vec::new();
    let mut i = 0usize;
    let mut in_block_comment = false;
    let mut in_string: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];

        if in_block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if let Some(q) = in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_string = None;
            }
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            in_string = Some(b);
            i += 1;
            continue;
        }

        if b == b':' && bytes.get(i + 1) == Some(&b'[') && bytes.get(i + 2) == Some(&b'+') {
            offsets.push(i);
            i += 3;
            continue;
        }
        i += 1;
    }

    offsets
}

fn legacy_append_range(text: &str, offset: usize) -> (rowan::TextSize, rowan::TextSize) {
    let rest = &text[offset..];
    let line_end = rest.find('\n').unwrap_or(rest.len());
    let line = &rest[..line_end];
    let len = line.find(']').map_or(3, |close| close + 1);
    let end = offset + len;
    (
        rowan::TextSize::from(offset as u32),
        rowan::TextSize::from(end as u32),
    )
}

fn allow_lines_for_node(text: &str, node: &SyntaxNode) -> Vec<usize> {
    let mut lines = vec![offset_to_position(text, node.text_range().start()).line as usize];
    let mut ancestor = node.parent();
    while let Some(parent) = ancestor {
        if matches!(parent.kind(), YtlKind::Block | YtlKind::TemplateDecl) {
            lines.push(offset_to_position(text, parent.text_range().start()).line as usize);
        }
        ancestor = parent.parent();
    }
    lines
}

fn template_param_specs(
    node: &SyntaxNode,
) -> Vec<(String, Option<String>, rowan::TextRange, Option<rowan::TextRange>)> {
    let Some(params_node) = node
        .children()
        .find(|child| child.kind() == YtlKind::TemplateParams)
    else {
        return Vec::new();
    };

    let mut specs: Vec<(String, Option<String>, rowan::TextRange, Option<rowan::TextRange>)> =
        Vec::new();
    let mut current: Option<(String, Option<String>, rowan::TextRange, Option<rowan::TextRange>)> =
        None;

    for token in params_node
        .children_with_tokens()
        .filter_map(|element| element.into_token())
    {
        match token.kind() {
            YtlKind::TemplateParam => {
                if let Some(spec) = current.take() {
                    specs.push(spec);
                }
                current = Some((
                    token.text().trim().to_string(),
                    None,
                    token.text_range(),
                    None,
                ));
            }
            YtlKind::TemplateParamType => {
                if let Some(spec) = current.as_mut() {
                    spec.1 = Some(token.text().trim().to_string());
                    spec.3 = Some(token.text_range());
                }
            }
            _ => {}
        }
    }

    if let Some(spec) = current {
        specs.push(spec);
    }

    specs
}

fn template_header_has_colon(text: &str, params: &SyntaxNode) -> bool {
    let end = usize::from(params.text_range().end());
    let rest = text.get(end..).unwrap_or("");
    let line_end = rest.find('\n').unwrap_or(rest.len());
    rest[..line_end]
        .trim_start_matches([' ', '\t'])
        .starts_with(':')
}

fn validate_template_declarations(
    cst: &SyntaxNode,
    all_templates: &HashMap<String, Vec<templates::TemplateInfo>>,
    text: &str,
    locale: &locales::Locale,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut seen = HashSet::new();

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
        let params_node = node
            .children()
            .find(|child| child.kind() == YtlKind::TemplateParams);
        let missing_colon = params_node
            .as_ref()
            .is_some_and(|params| !template_header_has_colon(text, params));
        if missing_colon {
            let range = params_node
                .as_ref()
                .map(SyntaxNode::text_range)
                .unwrap_or_else(|| node.text_range());
            diagnostics.push(create_err(
                text,
                range.start(),
                range.end(),
                &format!(
                    "{}\n{}",
                    locale.template_missing_colon, locale.template_missing_colon_msg
                ),
            ));
        }

        let specs = template_param_specs(&node);
        let info = all_templates.get(&name).and_then(|items| {
            items
                .iter()
                .find(|info| info.node.text_range() == node.text_range())
        });

        let signature_key = format!(
            "{}({})",
            name,
            specs
                .iter()
                .map(|(_, ty, _, _)| ty.as_deref().unwrap_or("?"))
                .collect::<Vec<_>>()
                .join(",")
        );
        if !seen.insert(signature_key) {
            let range = name_token.text_range();
            diagnostics.push(create_err(
                text,
                range.start(),
                range.end(),
                &format!(
                    "{}\n{}",
                    locale.template_duplicate.replacen("{}", &name, 1),
                    locale.template_duplicate_msg.replacen("{}", &name, 1)
                ),
            ));
        }

        for (param_name, param_type, range, type_range) in specs {
            match param_type {
                None => diagnostics.push(create_err(
                    text,
                    range.start(),
                    range.end(),
                    &format!(
                        "{}\n{}",
                        locale
                            .template_param_type_required
                            .replacen("{}", &name, 1)
                            .replacen("{}", &param_name, 1),
                        locale
                            .template_param_type_required_msg
                            .replacen("{}", &name, 1)
                            .replacen("{}", &param_name, 1)
                    ),
                )),
                Some(param_type) if !templates::is_template_type(&param_type) => {
                    let allowed = templates::TEMPLATE_TYPES
                        .iter()
                        .map(|(type_name, _)| *type_name)
                        .collect::<Vec<_>>()
                        .join(", ");
                    let type_range = type_range.unwrap_or(range);
                    diagnostics.push(create_err(
                        text,
                        type_range.start(),
                        type_range.end(),
                        &format!(
                            "{}\n{}",
                            locale
                                .template_unknown_type
                                .replacen("{}", &param_type, 1)
                                .replacen("{}", &name, 1)
                                .replacen("{}", &param_name, 1),
                            locale.template_unknown_type_msg.replacen("{}", &allowed, 1)
                        ),
                    ));
                }
                Some(_) => {}
            }
        }

        let Some(info) = info else {
            continue;
        };

        if info.body_is_empty() {
            if missing_colon {
                continue;
            }
            let range = name_token.text_range();
            if info.params.is_empty() {
                diagnostics.push(create_warning(
                    text,
                    range.start(),
                    range.end(),
                    &format!(
                        "{}\n{}",
                        locale.template_empty_body.replacen("{}", &name, 1),
                        locale.template_empty_body_msg.replacen("{}", &name, 1)
                    ),
                ));
            } else {
                diagnostics.push(create_err(
                    text,
                    range.start(),
                    range.end(),
                    &format!(
                        "{}\n{}",
                        locale
                            .template_empty_body_with_params
                            .replacen("{}", &name, 1),
                        locale
                            .template_empty_body_with_params_msg
                            .replacen("{}", &name, 1)
                    ),
                ));
            }
            continue;
        }

        for index in info.unused_param_indices() {
            let Some(param_name) = info.params.get(index) else {
                continue;
            };
            let Some(range) = info.param_range_with_type(index) else {
                continue;
            };

            let mut diagnostic = create_warning(
                text,
                range.start(),
                range.end(),
                &format!(
                    "{}\n{}",
                    locale
                        .template_unused_param
                        .replacen("{}", param_name, 1)
                        .replacen("{}", &name, 1),
                    locale
                        .template_unused_param_msg
                        .replacen("{}", param_name, 1)
                        .replacen("{}", &name, 1)
                ),
            );
            diagnostic.tags = Some(vec![DiagnosticTag::UNNECESSARY]);
            diagnostics.push(diagnostic);
        }
    }
}

fn validate_template_call(
    call: &templates::TemplateCallInfo,
    templates: &HashMap<String, Vec<templates::TemplateInfo>>,
    text: &str,
    directive_scan: &directives::DirectiveScan,
    locale: &locales::Locale,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let range = rowan::TextRange::new(
        call.call_name_range.start(),
        call.call_node.text_range().end(),
    );

    match templates::expand_call(call, templates) {
        Err(error) => {
            if matches!(
                &error.kind,
                TemplateErrorKind::TypeMismatch | TemplateErrorKind::NoMatchingOverload
            ) && error.arg_index.is_some_and(|index| {
                call.args
                    .get(index)
                    .is_some_and(|arg| templates::is_bare_bool_literal(arg))
            }) {
                return;
            }
            let message = match error.kind {
                TemplateErrorKind::Unknown => format!(
                    "{}\n{}",
                    locale.template_unknown.replacen("{}", &error.template, 1),
                    locale
                        .template_unknown_msg
                        .replacen("{}", &error.template, 1)
                ),
                TemplateErrorKind::Arity => {
                    let params = templates
                        .get(&error.template)
                        .and_then(|items| items.first())
                        .map(|template| template.signature())
                        .unwrap_or_default();
                    format!(
                        "{}\n{}",
                        locale
                            .template_arity
                            .replacen("{}", &error.template, 1)
                            .replacen("{}", &error.expected.to_string(), 1)
                            .replacen("{}", &error.actual.to_string(), 1),
                        locale
                            .template_arity_msg
                            .replacen("{}", &error.template, 1)
                            .replacen("{}", &params, 1)
                    )
                }
                TemplateErrorKind::TypeMismatch => {
                    let expected = error.expected_type.as_deref().unwrap_or("unknown");
                    let actual = error.actual_type.as_deref().unwrap_or("unknown");
                    let position = error.arg_index.map_or(0, |index| index + 1);
                    format!(
                        "{}\n{}",
                        locale
                            .template_type_mismatch
                            .replacen("{}", &error.template, 1)
                            .replacen("{}", &position.to_string(), 1)
                            .replacen("{}", expected, 1)
                            .replacen("{}", actual, 1),
                        locale
                            .template_type_mismatch_msg
                            .replacen("{}", &error.template, 1)
                            .replacen("{}", expected, 1)
                            .replacen("{}", actual, 1)
                    )
                }
                TemplateErrorKind::NoMatchingOverload => {
                    let available = if error.available.is_empty() {
                        templates
                            .get(&error.template)
                            .map(|items| {
                                items
                                    .iter()
                                    .map(|template| template.signature())
                                    .collect::<Vec<_>>()
                                    .join("; ")
                            })
                            .unwrap_or_default()
                    } else {
                        error.available.join("; ")
                    };
                    if let (Some(index), Some(expected), Some(actual)) = (
                        error.arg_index,
                        error.expected_type.as_deref(),
                        error.actual_type.as_deref(),
                    ) {
                        let param = templates
                            .get(&error.template)
                            .and_then(|items| items.first())
                            .and_then(|template| template.params.get(index).cloned())
                            .unwrap_or_else(|| format!("arg{}", index + 1));
                        format!(
                            "{}\n{}",
                            locale
                                .template_arg_type_mismatch
                                .replacen("{}", &param, 1)
                                .replacen("{}", &error.template, 1),
                            locale
                                .template_arg_type_mismatch_msg
                                .replacen("{}", expected, 1)
                                .replacen("{}", actual, 1)
                                .replacen("{}", &available, 1)
                        )
                    } else {
                        format!(
                            "{}\n{}",
                            locale
                                .template_no_matching_overload
                                .replacen("{}", &error.template, 1)
                                .replacen("{}", &error.actual.to_string(), 1),
                            locale
                                .template_no_matching_overload_msg
                                .replacen("{}", &available, 1)
                        )
                    }
                }
                TemplateErrorKind::Cycle | TemplateErrorKind::Depth => {
                    let chain = error.chain.join(" -> ");
                    format!(
                        "{}\n{}",
                        locale.template_recursion.replacen("{}", &chain, 1),
                        locale.template_recursion_msg.replacen("{}", &chain, 1)
                    )
                }
            };

            diagnostics.push(create_err(text, range.start(), range.end(), &message));
        }
        Ok(fields) => {
            let call_lines = allow_lines_for_node(text, &call.block_node);

            for field in fields {
                let mut allow_lines = call_lines.clone();
                allow_lines.extend(allow_lines_for_node(text, &field.source));
                let allowed_security = directive_scan.allows_for_lines(allow_lines);

                validate_generated_field(
                    text,
                    &field.values,
                    field.inherited_type.as_deref(),
                    range,
                    &call.arg_ranges,
                    &call.args,
                    &allowed_security,
                    locale,
                    diagnostics,
                );
            }
        }
    }
}

fn validate_generated_field(
    text: &str,
    values: &[String],
    inherited_type: Option<&str>,
    block_name_range: rowan::TextRange,
    arg_ranges: &[rowan::TextRange],
    call_args: &[String],
    allowed_security: &[String],
    locale: &locales::Locale,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if let Some(inherited_type) = inherited_type {
        let type_key = inherited_type.to_ascii_lowercase();
        for value in values {
            let value = value.trim();
            if !value.is_empty() {
                let range =
                    find_arg_range_for_value(value, call_args, arg_ranges, block_name_range);
                validate_generated_scalar(
                    text,
                    &type_key,
                    value,
                    range,
                    allowed_security,
                    locale,
                    diagnostics,
                );
            }
        }
        return;
    }

    if let Some(header_idx) = values.iter().position(|value| {
        let value = value.trim();
        value.starts_with('>') && value.trim_end().ends_with('[')
    }) {
        let header = values[header_idx].trim();
        let after_arrow = header.trim_start_matches('>').trim();
        let type_name = after_arrow
            .split(|c: char| c.is_whitespace() || c == '[')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();

        if !type_name.is_empty() {
            let type_key = type_name.to_ascii_lowercase();
            for value in &values[header_idx + 1..] {
                let value = value.trim();
                let range =
                    find_arg_range_for_value(value, call_args, arg_ranges, block_name_range);
                validate_generated_scalar(
                    text,
                    &type_key,
                    value,
                    range,
                    allowed_security,
                    locale,
                    diagnostics,
                );
            }
        }
        return;
    }

    let mut index = 0;
    while index < values.len() {
        let value = values[index].trim();
        if value.is_empty() {
            index += 1;
            continue;
        }

        if let Some((_, right_side)) = value.split_once('>') {
            let mut parts = right_side.trim().splitn(2, char::is_whitespace);
            let type_name = parts.next().unwrap_or("").trim();
            let scalar = parts.next().unwrap_or("").trim();

            if type_name.is_empty() || scalar.is_empty() {
                let range =
                    find_arg_range_for_value(value, call_args, arg_ranges, block_name_range);
                diagnostics.push(create_err(
                    text,
                    range.start(),
                    range.end(),
                    &format!(
                        "{}\n{}",
                        locale.type_missing_value, locale.type_missing_value_msg
                    ),
                ));
                index += 1;
                continue;
            }

            let type_key = type_name.to_ascii_lowercase();
            let range = find_arg_range_for_value(scalar, call_args, arg_ranges, block_name_range);
            validate_generated_scalar(
                text,
                &type_key,
                scalar,
                range,
                allowed_security,
                locale,
                diagnostics,
            );
            index += 1;
            continue;
        }

        if let Some(reason) = validators::validate_range_bounds(value, locale) {
            let range = find_arg_range_for_value(value, call_args, arg_ranges, block_name_range);
            diagnostics.push(create_err(
                text,
                range.start(),
                range.end(),
                &format!("{}\n{}", reason.title, reason.message),
            ));
        }
        index += 1;
    }
}

fn validate_generated_scalar(
    text: &str,
    type_key: &str,
    value: &str,
    range: rowan::TextRange,
    allowed_security: &[String],
    locale: &locales::Locale,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if matches!(
        type_key,
        "string" | "int" | "float" | "bool" | "range" | "percentage" | "vec2" | "vec3"
    ) {
        if !templates::type_matches(value, Some(type_key)) {
            diagnostics.push(create_err(
                text,
                range.start(),
                range.end(),
                &format!(
                    "{}\n{}",
                    locale
                        .template_value_type_mismatch
                        .replacen("{}", type_key, 1),
                    locale
                        .template_value_type_mismatch_msg
                        .replacen("{}", value, 1)
                        .replacen("{}", type_key, 1)
                ),
            ));
        } else if type_key == "range" {
            if let Some(reason) = validators::validate_range_bounds(value, locale) {
                diagnostics.push(create_err(
                    text,
                    range.start(),
                    range.end(),
                    &format!("{}\n{}", reason.title, reason.message),
                ));
            }
        }
        return;
    }

    match validate_typed_scalar(type_key, value, locale) {
        Err(reason) => {
            diagnostics.push(create_err(
                text,
                range.start(),
                range.end(),
                &format!("{}\n{}", reason.title, reason.message),
            ));
        }
        Ok(()) => {
            for warn in typed_security_warnings(type_key, value, allowed_security, locale) {
                diagnostics.push(create_security_diagnostic(
                    text,
                    range.start(),
                    range.end(),
                    &warn,
                ));
            }
        }
    }
}

const MAX_REFERENCE_DEPTH: usize = 32;

#[derive(Clone)]
struct FieldReference {
    raw: String,
    block_path: String,
    field: String,
}

enum ReferenceClass {
    None,
    Invalid(String),
    Valid(FieldReference),
}

struct ResolvedField {
    value: String,
    explicit_type: Option<String>,
}

enum ReferenceFailure {
    BlockNotFound {
        block: String,
    },
    FieldNotFound {
        block: String,
        field: String,
    },
    Cycle {
        chain: Vec<String>,
    },
    Depth {
        max: usize,
    },
    LinkTypeMismatch {
        field: String,
        expected: String,
        actual: String,
    },
    InvalidTarget {
        field: String,
        value: String,
    },
}

fn build_block_index(cst: &SyntaxNode) -> HashMap<String, SyntaxNode> {
    let mut index = HashMap::new();

    for block in cst
        .descendants()
        .filter(|node| node.kind() == YtlKind::Block)
    {
        if block
            .ancestors()
            .any(|ancestor| ancestor.kind() == YtlKind::TemplateDecl)
        {
            continue;
        }
        let prefix = enclosing_block_path(&block);
        for name in direct_block_names(&block) {
            let key = if prefix.is_empty() {
                name
            } else {
                format!("{}.{}", prefix, name)
            };
            index.entry(key).or_insert_with(|| block.clone());
        }
    }

    index
}

fn direct_block_names(block: &SyntaxNode) -> Vec<String> {
    block
        .children_with_tokens()
        .filter_map(|el| el.into_token())
        .filter(|token| token.kind() == YtlKind::BlockName)
        .map(|token| token.text().trim().to_string())
        .filter(|name| !name.is_empty())
        .collect()
}

fn first_block_name(block: &SyntaxNode) -> Option<String> {
    direct_block_names(block).into_iter().next()
}

fn enclosing_block_path(node: &SyntaxNode) -> String {
    let mut names = Vec::new();
    let mut current = node.parent();

    while let Some(ancestor) = current {
        if ancestor.kind() == YtlKind::Block {
            if let Some(name) = first_block_name(&ancestor) {
                names.push(name);
            }
        }
        current = ancestor.parent();
    }

    names.reverse();
    names.join(".")
}

fn field_label(field: &SyntaxNode, name: &str) -> String {
    let block_path = enclosing_block_path(field);
    if block_path.is_empty() {
        name.to_string()
    } else {
        format!("{}.{}", block_path, name)
    }
}

fn direct_field_name(node: &SyntaxNode) -> Option<String> {
    if !matches!(node.kind(), YtlKind::Field | YtlKind::ConstKeyword) {
        return None;
    }

    node.children_with_tokens()
        .filter_map(|el| el.into_token())
        .filter(|token| token.kind() == YtlKind::FieldName)
        .last()
        .map(|token| token.text().trim().to_string())
}

fn find_direct_field(block: &SyntaxNode, name: &str) -> Option<SyntaxNode> {
    block
        .children()
        .find(|child| direct_field_name(child).as_deref() == Some(name))
}

fn field_values(field: &SyntaxNode) -> Vec<String> {
    field
        .children_with_tokens()
        .filter_map(|el| el.into_token())
        .filter(|token| matches!(token.kind(), YtlKind::FieldValue | YtlKind::Reference))
        .map(|token| token.text().trim().to_string())
        .collect()
}

fn split_typed_field_values(values: &[String]) -> (Option<String>, String) {
    let joined = values.join(" ");
    let trimmed = joined.trim();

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

fn is_reference_ident(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
}

fn classify_reference(raw: &str) -> ReferenceClass {
    let raw = raw.trim();
    if !raw.starts_with('*') {
        return ReferenceClass::None;
    }

    let body = &raw[1..];
    if body.is_empty() || body.chars().any(|c| c.is_whitespace()) {
        return ReferenceClass::Invalid(raw.to_string());
    }

    let segments: Vec<&str> = body.split('.').collect();
    if segments.len() < 2 || !segments.iter().all(|segment| is_reference_ident(segment)) {
        return ReferenceClass::Invalid(raw.to_string());
    }

    let field = segments.last().unwrap().to_string();
    let block_path = segments[..segments.len() - 1].join(".");

    ReferenceClass::Valid(FieldReference {
        raw: raw.to_string(),
        block_path,
        field,
    })
}

fn resolve_field_reference(
    reference: &FieldReference,
    blocks: &HashMap<String, SyntaxNode>,
    stack: &mut Vec<String>,
) -> Result<ResolvedField, ReferenceFailure> {
    if stack.len() >= MAX_REFERENCE_DEPTH {
        return Err(ReferenceFailure::Depth {
            max: MAX_REFERENCE_DEPTH,
        });
    }

    let block =
        blocks
            .get(&reference.block_path)
            .ok_or_else(|| ReferenceFailure::BlockNotFound {
                block: reference.block_path.clone(),
            })?;

    let field = find_direct_field(block, &reference.field).ok_or_else(|| {
        ReferenceFailure::FieldNotFound {
            block: reference.block_path.clone(),
            field: reference.field.clone(),
        }
    })?;

    let key = format!("{}.{}", reference.block_path, reference.field);
    if stack.iter().any(|seen| seen == &key) {
        let mut chain = stack.clone();
        chain.push(key);
        return Err(ReferenceFailure::Cycle { chain });
    }

    stack.push(key.clone());

    let result = (|| {
        let values = field_values(&field);
        let (own_type, raw_value) = split_typed_field_values(&values);

        match classify_reference(&raw_value) {
            ReferenceClass::Valid(inner) => {
                let resolved = resolve_field_reference(&inner, blocks, stack)?;
                if let (Some(expected), Some(actual)) = (&own_type, &resolved.explicit_type) {
                    if !expected.eq_ignore_ascii_case(actual) {
                        return Err(ReferenceFailure::LinkTypeMismatch {
                            field: key,
                            expected: expected.clone(),
                            actual: actual.clone(),
                        });
                    }
                }
                Ok(ResolvedField {
                    value: resolved.value,
                    explicit_type: own_type.or(resolved.explicit_type),
                })
            }
            ReferenceClass::Invalid(value) => {
                Err(ReferenceFailure::InvalidTarget { field: key, value })
            }
            ReferenceClass::None => Ok(ResolvedField {
                value: raw_value,
                explicit_type: own_type,
            }),
        }
    })();

    stack.pop();
    result
}

fn format_reference_failure(
    locale: &locales::Locale,
    source: &str,
    raw: &str,
    failure: &ReferenceFailure,
) -> String {
    let (title, message) = match failure {
        ReferenceFailure::BlockNotFound { block } => (
            &locale.ref_block_not_found,
            locale
                .ref_block_not_found_msg
                .replacen("{}", source, 1)
                .replacen("{}", raw, 1)
                .replacen("{}", block, 1),
        ),
        ReferenceFailure::FieldNotFound { block, field } => (
            &locale.ref_field_not_found,
            locale
                .ref_field_not_found_msg
                .replacen("{}", source, 1)
                .replacen("{}", raw, 1)
                .replacen("{}", block, 1)
                .replacen("{}", field, 1),
        ),
        ReferenceFailure::Cycle { chain } => {
            let chain_text = format!("{} -> {}", source, chain.join(" -> "));
            (
                &locale.ref_cycle,
                locale.ref_cycle_msg.replacen("{}", &chain_text, 1),
            )
        }
        ReferenceFailure::Depth { max } => (
            &locale.ref_depth,
            locale
                .ref_depth_msg
                .replacen("{}", source, 1)
                .replacen("{}", &max.to_string(), 1),
        ),
        ReferenceFailure::LinkTypeMismatch {
            field,
            expected,
            actual,
        } => (
            &locale.ref_link_type_mismatch,
            locale
                .ref_link_type_mismatch_msg
                .replacen("{}", field, 1)
                .replacen("{}", expected, 1)
                .replacen("{}", actual, 1),
        ),
        ReferenceFailure::InvalidTarget { field, value } => (
            &locale.ref_invalid,
            locale
                .ref_invalid_msg
                .replacen("{}", value, 1)
                .replacen("{}", field, 1),
        ),
    };

    format!("{}\n{}", title, message)
}

fn typed_value_token_bounds(node: &SyntaxNode) -> (usize, usize) {
    node.children_with_tokens()
        .filter_map(|el| el.into_token())
        .find(|t| t.kind() == YtlKind::FieldValue && t.text().contains('>'))
        .map(|t| {
            (
                usize::from(t.text_range().start()),
                usize::from(t.text_range().end()),
            )
        })
        .unwrap_or_else(|| {
            (
                usize::from(node.text_range().start()),
                usize::from(node.text_range().end()),
            )
        })
}

fn find_value_range(node: &SyntaxNode, target: &str) -> rowan::TextRange {
    for element in node.children_with_tokens() {
        if let Some(token) = element.as_token() {
            if token.kind() == YtlKind::FieldValue && token.text().trim() == target {
                let text = token.text();
                if let Some(arrow_idx) = text.find('>') {
                    let after_arrow = &text[arrow_idx + 1..];
                    if let Some(first_ws) = after_arrow.find(char::is_whitespace) {
                        let value_str = &after_arrow[first_ws..].trim();
                        if !value_str.is_empty() {
                            if let Some(offset) = text.find(value_str) {
                                let start = token.text_range().start()
                                    + rowan::TextSize::from(offset as u32);
                                let end = start + rowan::TextSize::from(value_str.len() as u32);
                                return rowan::TextRange::new(start, end);
                            }
                        }
                    }
                }
                return token.text_range();
            }
        }
    }
    node.text_range()
}

/// Returns the TextRange of the argument in `call_args` whose trimmed value matches `target`.
/// If no exact match, returns `block_name_range` (fallback).
fn find_arg_range_for_value(
    target: &str,
    call_args: &[String],
    arg_ranges: &[rowan::TextRange],
    block_name_range: rowan::TextRange,
) -> rowan::TextRange {
    let target_trimmed = target.trim();
    for (idx, arg) in call_args.iter().enumerate() {
        if arg.trim() == target_trimmed && idx < arg_ranges.len() {
            return arg_ranges[idx];
        }
    }
    block_name_range
}

fn find_reference_range(node: &SyntaxNode, target: &str) -> rowan::TextRange {
    for element in node.children_with_tokens() {
        if let Some(token) = element.as_token() {
            if matches!(token.kind(), YtlKind::Reference | YtlKind::FieldValue) {
                if let Some(idx) = token.text().rfind(target) {
                    let start = token.text_range().start() + rowan::TextSize::from(idx as u32);
                    let end = start + rowan::TextSize::from(target.len() as u32);
                    return rowan::TextRange::new(start, end);
                }
            }
        }
    }
    node.text_range()
}

fn create_err(
    text: &str,
    start: rowan::TextSize,
    end: rowan::TextSize,
    message: &str,
) -> Diagnostic {
    let start_pos = offset_to_position(text, start);
    let end_pos = offset_to_position(text, end);
    Diagnostic {
        range: Range {
            start: start_pos,
            end: end_pos,
        },
        severity: Some(DiagnosticSeverity::ERROR),
        message: message.to_string(),
        ..Default::default()
    }
}

fn create_warning(
    text: &str,
    start: rowan::TextSize,
    end: rowan::TextSize,
    message: &str,
) -> Diagnostic {
    let start_pos = offset_to_position(text, start);
    let end_pos = offset_to_position(text, end);
    Diagnostic {
        range: Range {
            start: start_pos,
            end: end_pos,
        },
        severity: Some(DiagnosticSeverity::WARNING),
        message: message.to_string(),
        ..Default::default()
    }
}

fn create_security_diagnostic(
    text: &str,
    start: rowan::TextSize,
    end: rowan::TextSize,
    warn: &ValidationError,
) -> Diagnostic {
    let mut diagnostic = create_warning(
        text,
        start,
        end,
        &format!("{}\n{}", warn.title, warn.message),
    );
    if warn.is_info {
        diagnostic.severity = Some(DiagnosticSeverity::INFORMATION);
    }
    let code = warn
        .rule
        .or(warn.security_category)
        .unwrap_or("security");
    diagnostic.code = Some(NumberOrString::String(code.to_string()));
    diagnostic
}

fn security_warning_allowed(warn: &ValidationError, allowed_security: &[String]) -> bool {
    if let Some(rule) = warn.rule {
        return !directives::security_rule_allowed(allowed_security, rule);
    }
    if let Some(category) = warn.security_category {
        return !directives::security_allowed(allowed_security, category);
    }
    true
}

fn validate_allow_directives(
    text: &str,
    locale: &locales::Locale,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut offset = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line = raw_line.trim_end_matches('\n').trim_end_matches('\r');
        if let Some(Err(invalid)) = directives::parse_directive_line_checked(line) {
            let trimmed = line.trim_start();
            let lead = line.len() - trimmed.len();
            let after_open = trimmed.get(7..).unwrap_or("");
            let (start, end) = if let Some(pos) = after_open.find(&invalid) {
                let start = offset + lead + 7 + pos;
                (start, start + invalid.len())
            } else {
                (offset + lead, offset + trimmed.len())
            };
            let title = locale.security_unknown_rule.replacen("{}", &invalid, 1);
            let message = locale.security_unknown_rule_msg.replacen("{}", &invalid, 1);
            diagnostics.push(create_warning(
                text,
                rowan::TextSize::from(start as u32),
                rowan::TextSize::from(end as u32),
                &format!("{title}\n{message}"),
            ));
        }
        offset += raw_line.len();
    }
}

pub fn offset_to_position(text: &str, offset: rowan::TextSize) -> Position {
    let byte_offset = u32::from(offset) as usize;
    let mut line = 0;
    let mut col = 0;
    for (i, c) in text.char_indices() {
        if i >= byte_offset {
            break;
        }
        if c == '\n' {
            line += 1;
            col = 0;
        } else if c != '\r' {
            col += c.len_utf16();
        }
    }
    Position {
        line: line as u32,
        character: col as u32,
    }
}

fn validate_typed_scalar(
    type_key: &str,
    value: &str,
    locale: &locales::Locale,
) -> Result<(), ValidationError> {
    match type_key {
        "ipv4" => validators::validate_ipv4(value, locale),
        "ipv6" => validators::validate_ipv6(value, locale),
        "cidr" => validators::validate_cidr(value, locale),
        "ipv4.port" => validators::validate_ipv4_port(value, locale),
        "ipv6.port" => validators::validate_ipv6_port(value, locale),
        "cidr.port" => validators::validate_cidr_port(value, locale),
        "mac" => validators::validate_mac(value, locale),
        "uuid" => validators::validate_uuid(value, locale),
        "port" => validators::validate_port(value, locale),
        "regex" => validators::validate_regex(value, locale),
        "url" => validators::validate_url(value, locale),
        "email" => validators::validate_email(value, locale),
        _ => Err(ValidationError::new(
            &locale.unknown_type.replacen("{}", type_key, 1),
            &locale.allowed_types,
        )),
    }
}

fn push_security_warning(
    warnings: &mut Vec<ValidationError>,
    warning: Option<ValidationError>,
    allowed_security: &[String],
) {
    if let Some(warn) = warning {
        if security_warning_allowed(&warn, allowed_security) {
            warnings.push(warn);
        }
    }
}

fn collect_port_diagnostics(
    port: &str,
    allowed_security: &[String],
    locale: &locales::Locale,
    warnings: &mut Vec<ValidationError>,
) {
    push_security_warning(
        warnings,
        security::check_port_security(port, locale),
        allowed_security,
    );
}

fn typed_security_warnings(
    type_key: &str,
    value: &str,
    allowed_security: &[String],
    locale: &locales::Locale,
) -> Vec<ValidationError> {
    let mut warnings = Vec::new();
    match type_key {
        "ipv4" | "ipv6" => {
            push_security_warning(
                &mut warnings,
                security::check_ssrf_risk(value, locale),
                allowed_security,
            );
        }
        "ipv4.port" => {
            if let Some((ip, port)) = value.split_once(':') {
                push_security_warning(
                    &mut warnings,
                    security::check_ssrf_risk(ip, locale),
                    allowed_security,
                );
                collect_port_diagnostics(port, allowed_security, locale, &mut warnings);
            }
        }
        "ipv6.port" => {
            if let Some((ip, port)) = validators::split_ipv6_port_parts(value) {
                push_security_warning(
                    &mut warnings,
                    security::check_ssrf_risk(ip, locale),
                    allowed_security,
                );
                collect_port_diagnostics(port, allowed_security, locale, &mut warnings);
            }
        }
        "cidr.port" => {
            if let Some((cidr, port)) = validators::split_cidr_port_parts(value) {
                push_security_warning(
                    &mut warnings,
                    security::check_cidr_security(&cidr, locale),
                    allowed_security,
                );
                collect_port_diagnostics(port, allowed_security, locale, &mut warnings);
            }
        }
        "cidr" => {
            push_security_warning(
                &mut warnings,
                security::check_cidr_security(value, locale),
                allowed_security,
            );
        }
        "mac" => {
            push_security_warning(
                &mut warnings,
                security::check_mac_security(value, locale),
                allowed_security,
            );
        }
        "uuid" => {
            push_security_warning(
                &mut warnings,
                security::check_uuid_security(value, locale),
                allowed_security,
            );
        }
        "port" => collect_port_diagnostics(value, allowed_security, locale, &mut warnings),
        "regex" => {
            let clean_pattern = value
                .strip_prefix("y'")
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(value);
            push_security_warning(
                &mut warnings,
                security::check_regex_security(clean_pattern, locale),
                allowed_security,
            );
        }
        "url" => {
            push_security_warning(
                &mut warnings,
                security::check_url_security(value, locale),
                allowed_security,
            );
        }
        _ => {}
    }
    warnings
}

/// РЎРєР°РЅРёСЂСѓРµС‚ РІРµСЃСЊ РґРѕРєСѓРјРµРЅС‚, СѓС‡РёС‚С‹РІР°СЏ СЃС‚СЂРѕРєРё, Р±Р»РѕС‡РЅС‹Рµ РєРѕРјРјРµРЅС‚Р°СЂРёРё, РєР°РІС‹С‡РєРё Рё
/// РјРЅРѕРіРѕСЃС‚СЂРѕС‡РЅС‹Рµ РјР°СЃСЃРёРІС‹ `[ ... ]`. Р’РѕР·РІСЂР°С‰Р°РµС‚ РїРѕР·РёС†РёСЋ Рё Р»РѕРєР°Р»РёР·РѕРІР°РЅРЅС‹Рµ
/// Р·Р°РіРѕР»РѕРІРѕРє/СЃРѕРѕР±С‰РµРЅРёРµ РґР»СЏ РєР°Р¶РґРѕР№ РЅРµСЃР±Р°Р»Р°РЅСЃРёСЂРѕРІР°РЅРЅРѕР№ СЃРєРѕР±РєРё.
fn check_brackets_in_text(text: &str, locale: &locales::Locale) -> Vec<(usize, String, String)> {
    let mut diagnostics = Vec::new();
    let mut stack: Vec<(char, usize)> = Vec::new();
    let mut offset = 0usize;

    for token in tokenize(text) {
        match token.kind {
            TokenKind::OpenBracket => stack.push(('[', offset)),
            TokenKind::OpenParen => stack.push(('(', offset)),
            TokenKind::OpenBrace => stack.push(('{', offset)),
            TokenKind::CloseBracket => {
                if stack.pop().map(|(c, _)| c) != Some('[') {
                    diagnostics.push((
                        offset,
                        locale.syntax_unopened_bracket.clone(),
                        locale.syntax_unopened_bracket_msg.clone(),
                    ));
                }
            }
            TokenKind::CloseParen => {
                if stack.pop().map(|(c, _)| c) != Some('(') {
                    diagnostics.push((
                        offset,
                        locale.syntax_unopened_paren.clone(),
                        locale.syntax_unopened_paren_msg.clone(),
                    ));
                }
            }
            TokenKind::CloseBrace => {
                if stack.pop().map(|(c, _)| c) != Some('{') {
                    diagnostics.push((
                        offset,
                        locale.syntax_unopened_brace.clone(),
                        locale.syntax_unopened_brace_msg.clone(),
                    ));
                }
            }
            _ => {}
        }
        offset += token.text.len();
    }

    for (open, pos) in stack {
        let (title, msg) = match open {
            '[' => (
                locale.syntax_unclosed_bracket.clone(),
                locale.syntax_unclosed_bracket_msg.clone(),
            ),
            '(' => (
                locale.syntax_unclosed_paren.clone(),
                locale.syntax_unclosed_paren_msg.clone(),
            ),
            '{' => (
                locale.syntax_unclosed_brace.clone(),
                locale.syntax_unclosed_brace_msg.clone(),
            ),
            _ => continue,
        };
        diagnostics.push((pos, title, msg));
    }

    diagnostics
}
