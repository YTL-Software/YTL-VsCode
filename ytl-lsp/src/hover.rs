use crate::references::{ReferenceHit, ReferenceIndex};
use std::path::Path;
use tower_lsp_server::ls_types::{
    DiagnosticSeverity, Hover, HoverContents, MarkupContent, MarkupKind, Position, Range, Uri,
};
use ytl_core::append;
use ytl_core::cst_validator::offset_to_position;
use ytl_core::directives::{
    Directive, SECURITY_TYPES, parse_directive_line, security_allowed,
};
use ytl_core::locales::Locale;
use ytl_core::syntax::{SyntaxNode, YtlKind};
use ytl_core::validators::ValidationError;

fn format_info_hover(info: ValidationError, range: Option<Range>) -> Hover {
    let body = info
        .message
        .lines()
        .map(str::trim_start)
        .collect::<Vec<_>>()
        .join("\n\n");
    Hover {
        contents: HoverContents::Markup(MarkupContent {
            kind: MarkupKind::Markdown,
            value: format!("**{}**\n\n{}", info.title, body),
        }),
        range,
    }
}

fn merge_infos(mut infos: Vec<ValidationError>) -> Option<ValidationError> {
    if infos.is_empty() {
        return None;
    }
    let mut merged = infos.remove(0);
    for info in infos {
        merged.message.push_str("\n\n**");
        merged.message.push_str(&info.title);
        merged.message.push_str("**\n\n");
        merged.message.push_str(&info.message);
        if !info.is_info {
            merged.is_info = false;
        }
    }
    Some(merged)
}

fn has_blocking_diagnostic_on_line(
    cst: &SyntaxNode,
    text: &str,
    uri: &Uri,
    root_path: Option<&Path>,
    locale: &Locale,
    line: u32,
) -> bool {
    let diagnostics = ytl_core::cst_validator::validate(cst, text, uri, root_path, locale);
    diagnostics.iter().any(|diagnostic| {
        matches!(
            diagnostic.severity,
            Some(DiagnosticSeverity::ERROR) | Some(DiagnosticSeverity::WARNING)
        ) && diagnostic.range.start.line <= line
            && line <= diagnostic.range.end.line
    })
}

fn allow_security_target_range(line: &str) -> Option<(usize, usize)> {
    let trimmed = line.trim_start();
    let lead = line.len() - trimmed.len();
    let (rest, close) = if let Some(rest) = trimmed.strip_prefix("#allow<") {
        (rest, rest.find('>')?)
    } else if let Some(rest) = trimmed.strip_prefix("#allow(") {
        (rest, rest.find(')')?)
    } else {
        return None;
    };
    let inside = &rest[..close];
    let target = inside.trim();
    if target.is_empty() || !target.to_ascii_lowercase().starts_with("security.") {
        return None;
    }
    let target_lead = inside.len() - inside.trim_start().len();
    let start = lead + "#allow<".len() + target_lead;
    Some((start, start + target.len()))
}

use ytl_core::security_docs::{
    format_category_markdown, format_rule_markdown, security_rule_doc,
};

fn format_security_rule_hover(category: &str, rule: &str, language: &str) -> Option<String> {
    let doc = security_rule_doc(category, rule)?;
    Some(format_rule_markdown(doc, language))
}

fn format_security_category_hover(category: &str, language: &str) -> Option<String> {
    format_category_markdown(category, language)
}

fn security_hover(value: String) -> Hover {
    Hover {
        contents: HoverContents::Markup(MarkupContent {
            kind: MarkupKind::Markdown,
            value,
        }),
        range: None,
    }
}

fn security_allow_target_hover(target: &str, locale: &Locale, language: &str) -> Option<Hover> {
    let lower = target.to_ascii_lowercase();
    let rest = lower.strip_prefix("security.")?;
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.first() == Some(&"*") {
        return None;
    }
    let category = *parts.first().unwrap_or(&"");
    let known_category = SECURITY_TYPES.iter().any(|known| *known == category);
    if parts.len() == 2 && known_category {
        if parts[1] == "all" {
            return format_security_category_hover(category, language).map(security_hover);
        }
        if let Some(value) = format_security_rule_hover(category, parts[1], language) {
            return Some(security_hover(value));
        }
    } else if parts.len() == 1 && known_category {
        return format_security_category_hover(category, language).map(security_hover);
    }

    let title = locale
        .security_hover_rule_not_found
        .replacen("{}", target, 1);
    let message = locale
        .security_hover_rule_not_found_msg
        .replacen("{}", target, 1);
    Some(security_hover(format!("**{}**\n\n{}", title, message)))
}

fn composite_type_hover_info(
    type_name: &str,
    value: &str,
    _allowed_security: &[String],
    locale: &Locale,
) -> Option<ValidationError> {
    let mut infos = Vec::new();
    match type_name {
        "ipv4.port" => {
            if ytl_core::validators::validate_ipv4_port(value, locale).is_err() {
                return None;
            }
            let (ip, port) = value.split_once(':')?;
            if let Some(info) = ytl_core::network_db::check_ip_info(ip, locale) {
                infos.push(info);
            }
            if let Some(info) = ytl_core::security::check_port_info(port, locale) {
                infos.push(info);
            }
        }
        "ipv6.port" => {
            if ytl_core::validators::validate_ipv6_port(value, locale).is_err() {
                return None;
            }
            let (ip, port) = ytl_core::validators::split_ipv6_port_parts(value)?;
            if let Some(info) = ytl_core::network_db::check_ip_info(ip, locale) {
                infos.push(info);
            }
            if let Some(info) = ytl_core::security::check_port_info(port, locale) {
                infos.push(info);
            }
        }
        "cidr.port" => {
            if ytl_core::validators::validate_cidr_port(value, locale).is_err() {
                return None;
            }
            let (cidr, port) = ytl_core::validators::split_cidr_port_parts(value)?;
            if let Some((ip_part, _)) = cidr.split_once('/') {
                if let Some(info) = ytl_core::network_db::check_ip_info(ip_part, locale) {
                    infos.push(info);
                }
            }
            if let Some(info) = ytl_core::security::check_port_info(port, locale) {
                infos.push(info);
            }
        }
        _ => return None,
    }
    merge_infos(infos)
}

pub fn get_hover(
    cst: &SyntaxNode,
    position: Position,
    uri: &Uri,
    root_path: Option<&Path>,
    locale: &Locale,
    language: &str,
) -> Option<Hover> {
    let document_text = cst.text().to_string();
    let directive_scan = ytl_core::directives::scan(&document_text);

    let line_text = document_text
        .lines()
        .nth(position.line as usize)
        .unwrap_or_default();
    if let Some((start, end)) = allow_security_target_range(line_text) {
        let start_col = line_text[..start].encode_utf16().count() as u32;
        let end_col = line_text[..end].encode_utf16().count() as u32;
        if position.character >= start_col && position.character <= end_col {
            let target = &line_text[start..end];
            if let Some(hover) = security_allow_target_hover(target, locale, language) {
                return Some(hover);
            }
        }
    }
    if let Some(Directive::AllowSecurity(allow_type)) = parse_directive_line(line_text) {
        let title = locale.security_allow_warning.replacen("{}", &allow_type, 1);
        let message = locale
            .security_allow_warning_msg
            .replacen("{}", &allow_type, 1);

        return Some(Hover {
            contents: HoverContents::Markup(MarkupContent {
                kind: MarkupKind::Markdown,
                value: format!("**{}**\n\n`{}`\n\n{}", title, line_text.trim(), message),
            }),
            range: None,
        });
    }

    let line_has_reference = document_text
        .lines()
        .nth(position.line as usize)
        .map(|line| line.contains('*'))
        .unwrap_or(false);

    if line_has_reference {
        let index = ReferenceIndex::build(cst, &document_text, uri, root_path, locale);
        if let Some(hit) = index.reference_at(cst, &document_text, position) {
            return Some(reference_hover(&index, &hit, locale));
        }
    }

    let offset = position_to_offset(cst, position)?;

    // РџРѕР»СѓС‡Р°РµРј С‚РѕРєРµРЅ РїРѕРґ РєСѓСЂСЃРѕСЂРѕРј
    let token = cst.token_at_offset(offset).right_biased()?;
    let node = token.parent()?;

    // РС‰РµРј СЂРѕРґРёС‚РµР»СЊСЃРєРёР№ Field
    let mut field_node = None;
    let mut current = Some(node.clone());

    while let Some(n) = current {
        if n.kind() == YtlKind::Field {
            field_node = Some(n);
            break;
        }
        if n.kind() == YtlKind::Block || n.kind() == YtlKind::Root {
            break;
        }
        current = n.parent();
    }

    if let Some(field) = field_node {
        if let Some(name_token) = field
            .children_with_tokens()
            .filter_map(|el| el.into_token())
            .find(|t| t.kind() == YtlKind::FieldName)
        {
            let name = name_token.text().trim();

            if let Some(base_name) = name
                .strip_prefix('+')
                .map(str::trim)
                .filter(|base| !base.is_empty())
            {
                let mut markdown = locale
                    .hover_append_title
                    .replacen("{}", base_name, 1)
                    .replacen("{}", base_name, 1);
                markdown.push_str("\n\n");
                if let Some(declaration) = append::find_scope_declaration(&field, base_name) {
                    if let Some(type_name) = append::field_explicit_type(&declaration) {
                        markdown
                            .push_str(&locale.hover_append_type_line.replacen("{}", &type_name, 1));
                    } else {
                        markdown.push_str(
                            &locale
                                .hover_append_missing_type
                                .replacen("{}", base_name, 1),
                        );
                    }
                } else {
                    markdown.push_str(&locale.hover_append_not_found.replacen("{}", base_name, 1));
                }

                return Some(Hover {
                    contents: HoverContents::Markup(MarkupContent {
                        kind: MarkupKind::Markdown,
                        value: markdown,
                    }),
                    range: None,
                });
            }

            if name == "Include" {
                return Some(Hover {
                    contents: HoverContents::Markup(MarkupContent {
                        kind: MarkupKind::Markdown,
                        value: format!("**Include**\n\n{}", locale.hover_include_desc),
                    }),
                    range: None,
                });
            }

            let mut allow_lines =
                vec![offset_to_position(&document_text, field.text_range().start()).line as usize];
            let mut ancestor = field.parent();
            while let Some(parent) = ancestor {
                if parent.kind() == YtlKind::Block {
                    allow_lines.push(
                        offset_to_position(&document_text, parent.text_range().start()).line
                            as usize,
                    );
                }
                ancestor = parent.parent();
            }
            let allowed_security = directive_scan.allows_for_lines(allow_lines);

            // РўРµР»РµРјРµС‚СЂРёСЏ РїСЂРё РЅР°РІРµРґРµРЅРёРё РЅР° С‚РёРїРёР·РёСЂРѕРІР°РЅРЅС‹Рµ Р·РЅР°С‡РµРЅРёСЏ (> ipv4, > ipv6, > mac, > cidr, > uuid)
            for val_tok in field
                .children_with_tokens()
                .filter_map(|el| el.into_token())
                .filter(|t| t.kind() == YtlKind::FieldValue)
            {
                let raw_val = val_tok.text();
                let val = raw_val.trim();
                if let Some((_, right_side)) = val.split_once('>') {
                    let mut split_iter = right_side.trim().splitn(2, char::is_whitespace);
                    let type_name = split_iter.next().unwrap_or("").trim();
                    let value_to_check = split_iter.next().unwrap_or("").trim();

                    if value_to_check.is_empty() {
                        continue;
                    }

                    if security_allowed(&allowed_security, type_name) {
                        continue;
                    }

                    // Р’С‹С‡РёСЃР»СЏРµРј С‚РѕС‡РЅС‹Р№ Range СЃР°РјРѕРіРѕ Р·РЅР°С‡РµРЅРёСЏ (РЅР°РїСЂРёРјРµСЂ, РІСЃРµРіРѕ UUID РёР»Рё IPv6)
                    let val_range = raw_val.rfind(value_to_check).map(|rel_idx| {
                        let start_off =
                            val_tok.text_range().start() + rowan::TextSize::from(rel_idx as u32);
                        let end_off =
                            start_off + rowan::TextSize::from(value_to_check.len() as u32);
                        Range {
                            start: offset_to_position(&document_text, start_off),
                            end: offset_to_position(&document_text, end_off),
                        }
                    });

                    let info = match type_name {
                        "ipv4" | "ipv6" => {
                            ytl_core::network_db::check_ip_info(value_to_check, locale)
                        }
                        "mac" => ytl_core::security::check_mac_info(value_to_check, locale),
                        "cidr" => value_to_check.split_once('/').and_then(|(ip_part, _)| {
                            ytl_core::network_db::check_ip_info(ip_part, locale)
                        }),
                        "uuid" => ytl_core::security::check_uuid_info(value_to_check, locale),
                        "url" => ytl_core::security::check_url_info(value_to_check, locale),
                        "email" => ytl_core::security::check_email_info(value_to_check, locale),
                        "port" => ytl_core::security::check_port_info(value_to_check, locale),
                        "ipv4.port" | "ipv6.port" | "cidr.port" => composite_type_hover_info(
                            type_name,
                            value_to_check,
                            &allowed_security,
                            locale,
                        ),
                        _ => None,
                    };
                    if let Some(info) = info {
                        if !has_blocking_diagnostic_on_line(
                            cst,
                            &document_text,
                            uri,
                            root_path,
                            locale,
                            position.line,
                        ) {
                            return Some(format_info_hover(info, val_range));
                        }
                    }
                }
            }
        }
    }

    // Р›РѕРіРёРєР° РґР»СЏ Const Рё Realm
    let (title, description) = match node.kind() {
        YtlKind::ConstKeyword => ("Const".to_string(), &locale.hover_const_desc),
        YtlKind::Realm => ("Realm".to_string(), &locale.hover_realm_desc),
        _ => return None,
    };

    Some(Hover {
        contents: HoverContents::Markup(MarkupContent {
            kind: MarkupKind::Markdown,
            value: format!("**{}**\n\n{}", title, description),
        }),
        range: None,
    })
}

fn reference_hover(index: &ReferenceIndex, hit: &ReferenceHit, locale: &Locale) -> Hover {
    let value = match index.resolve(&hit.parsed) {
        Ok(resolved) => {
            let declaration_line = offset_to_position(
                &resolved.target.text,
                resolved.target.node.text_range().start(),
            )
            .line
                + 1;
            let file_name = resolved
                .target
                .uri
                .to_file_path()
                .and_then(|path| {
                    path.file_name()
                        .map(|name| name.to_string_lossy().to_string())
                })
                .unwrap_or_else(|| locale.hover_current_file.clone());
            let type_name = resolved
                .type_name
                .as_deref()
                .unwrap_or(&locale.reference_untyped);
            let value_text = if resolved.value.is_empty() {
                &locale.reference_empty
            } else {
                &resolved.value
            };

            let mut markdown =
                locale
                    .hover_field_reference_title
                    .replacen("{}", &hit.parsed.raw, 1);
            markdown.push_str("\n\n");
            markdown.push_str(&format!(
                "{}\n",
                locale.hover_type_line.replacen("{}", type_name, 1)
            ));
            markdown.push_str(&format!(
                "{}\n",
                locale.hover_value_line.replacen("{}", value_text, 1)
            ));
            markdown.push_str(&format!(
                "{}\n",
                locale
                    .hover_declared_line
                    .replacen("{}", &resolved.target.name, 1)
                    .replacen("{}", &file_name, 1)
                    .replacen("{}", &declaration_line.to_string(), 1)
            ));
            if resolved.chain.len() > 1 {
                markdown.push_str(&format!(
                    "{}\n",
                    locale
                        .hover_chain_line
                        .replacen("{}", &resolved.chain.join(" -> "), 1)
                ));
            }

            markdown
        }
        Err(error) => format!(
            "{}\n\n{}",
            locale
                .hover_unresolved_title
                .replacen("{}", &hit.parsed.raw, 1),
            error.message
        ),
    };

    Hover {
        contents: HoverContents::Markup(MarkupContent {
            kind: MarkupKind::Markdown,
            value,
        }),
        range: Some(hit.range),
    }
}

pub fn position_to_offset(root: &SyntaxNode, position: Position) -> Option<rowan::TextSize> {
    let text = root.text().to_string();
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
            return Some(rowan::TextSize::from((line_start + index) as u32));
        }
        utf16 += ch.len_utf16() as u32;
    }

    Some(rowan::TextSize::from((line_start + line_text.len()) as u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ytl_core::cst_parser::parse_to_cst;
    use ytl_core::lexer::tokenize;
    use ytl_core::locales::load_locale;
    use ytl_core::syntax::SyntaxNode;

    fn hover_markdown_at(text: &str, line: u32, character: u32, language: &str) -> Option<String> {
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        let uri: Uri = "file:///tmp/hover.ytl".parse().unwrap();
        let hover = get_hover(
            &cst,
            Position { line, character },
            &uri,
            None,
            &load_locale(language),
            language,
        )?;

        match hover.contents {
            HoverContents::Markup(markup) => Some(markup.value),
            _ => None,
        }
    }

    #[test]
    fn document_level_allow_suppresses_security_info_in_every_block() {
        let without_allow =
            "C:\n    link > url https://example.com/\nCs:\n    link > url https://example.com/\n";
        assert!(
            hover_markdown_at(without_allow, 3, 16, "en").is_some(),
            "URL info must be shown without an allow directive"
        );

        let with_allow = "#allow<security.url>\nC:\n    link > url https://example.com/\nCs:\n    link > url https://example.com/\n";
        assert!(hover_markdown_at(with_allow, 2, 16, "en").is_none());
        assert!(hover_markdown_at(with_allow, 4, 16, "en").is_none());
    }

    fn assert_no_diagnostic_template_artifacts(hover: &str) {
        for forbidden in [
            "Безопасность:",
            "Пасхалка:",
            "Риск:",
            "Стандарт:",
            "Security:",
            "Easter Egg:",
            "Risk:",
            "Standard:",
            "{}",
            "/\\_/\\",
            "._____.",
            "( -.- )",
            "( ^.^ )",
            "( o_O )",
        ] {
            assert!(
                !hover.contains(forbidden),
                "forbidden diagnostic artifact {forbidden:?} in hover: {hover}"
            );
        }
    }

    #[test]
    fn allow_directive_hover_explains_security_risks() {
        let value =
            hover_markdown_at("#allow<security.cidr>\n", 0, 10, "en").expect("category hover");

        assert_eq!(value.lines().next(), Some("security.cidr.all"));
        assert!(value.contains("- `security.cidr.any` — "));
        assert_no_diagnostic_template_artifacts(&value);
    }

    #[test]
    fn allow_rule_hover_shows_rule_all_and_unknown_in_both_locales() {
        for language in ["en", "ru"] {
            let locale = load_locale(language);
            let hides_label = if language == "ru" {
                "Скрывает:"
            } else {
                "Hides:"
            };
            let why_label = if language == "ru" {
                "Почему опасно:"
            } else {
                "Why it is risky:"
            };
            let rule_line = "#allow<security.ipv4.metadata>";
            let rule = hover_markdown_at(rule_line, 0, 22, language).expect("granular rule hover");
            assert_eq!(rule.lines().next(), Some("security.ipv4.metadata"));
            assert_eq!(rule.split("\n\n").count(), 3, "{rule}");
            assert!(rule.contains(hides_label), "{rule}");
            assert!(rule.contains(why_label), "{rule}");
            assert_no_diagnostic_template_artifacts(&rule);
            for address in [
                "169.254.169.254",
                "169.254.170.2",
                "100.100.100.200",
                "192.0.0.192",
            ] {
                assert!(rule.contains(address), "missing {address} in {rule}");
            }
            assert!(rule.contains("IMDS"), "{rule}");
            assert!(rule.contains("IAM"), "{rule}");
            assert!(rule.contains("SSRF"), "{rule}");

            for line in ["#allow<security.ipv4.all>", "#allow<security.ipv4>"] {
                let character = line.find("ipv4").unwrap() as u32 + 1;
                let all = hover_markdown_at(line, 0, character, language).expect("category hover");
                assert_eq!(all.lines().next(), Some("security.ipv4.all"));
                assert_no_diagnostic_template_artifacts(&all);
                for rule in ytl_core::directives::security_rules_for("ipv4") {
                    let entry = format!("- `security.ipv4.{rule}` — ");
                    assert!(all.contains(&entry), "missing {rule} in {all}");
                }
            }

            let unknown_line = "#allow<security.ipv4.bogus>";
            let unknown =
                hover_markdown_at(unknown_line, 0, 22, language).expect("unknown rule hover");
            assert!(
                unknown.contains(&locale.security_hover_rule_not_found.replacen(
                    "{}",
                    "security.ipv4.bogus",
                    1
                ))
            );
            assert!(
                unknown.contains(&locale.security_hover_rule_not_found_msg.replacen(
                    "{}",
                    "security.ipv4.bogus",
                    1
                ))
            );
        }
    }

    #[test]
    fn every_registered_security_rule_has_localized_hover_text() {
        let registered_count: usize = ytl_core::directives::SECURITY_RULES
            .iter()
            .map(|(_, rules)| rules.len())
            .sum();
        assert_eq!(
            ytl_core::security_docs::SECURITY_RULE_DOCS.len(),
            registered_count,
            "static hover table must cover every registered security rule"
        );
        for language in ["en", "ru"] {
            let hides_label = if language == "ru" {
                "Скрывает:"
            } else {
                "Hides:"
            };
            let why_label = if language == "ru" {
                "Почему опасно:"
            } else {
                "Why it is risky:"
            };
            for (category, rules) in ytl_core::directives::SECURITY_RULES {
                for rule in *rules {
                    let expected_code = format!("security.{category}.{rule}");
                    let line = format!("#allow<{expected_code}>");
                    let hover = hover_markdown_at(&line, 0, 10, language).unwrap_or_else(|| {
                        panic!("missing hover for {category}.{rule} in {language}")
                    });
                    assert_eq!(
                        hover.lines().next(),
                        Some(expected_code.as_str()),
                        "{hover}"
                    );
                    assert_eq!(
                        hover.split("\n\n").count(),
                        3,
                        "hover must contain exactly three parts for {category}.{rule} ({language}): {hover}"
                    );
                    assert!(
                        hover.contains(hides_label),
                        "missing {hides_label} for {category}.{rule} ({language}): {hover}"
                    );
                    assert!(
                        hover.contains(why_label),
                        "missing {why_label} for {category}.{rule} ({language}): {hover}"
                    );
                    assert_no_diagnostic_template_artifacts(&hover);
                }
            }
        }
    }

    #[test]
    fn category_hover_lists_every_rule_for_both_locales() {
        for language in ["en", "ru"] {
            for (category, rules) in ytl_core::directives::SECURITY_RULES {
                let expected_header = format!("security.{category}.all");
                let all_line = format!("#allow<security.{category}.all>");
                let all = hover_markdown_at(&all_line, 0, 10, language).unwrap_or_else(|| {
                    panic!("missing category hover for {category} in {language}")
                });
                assert_eq!(all.lines().next(), Some(expected_header.as_str()), "{all}");
                assert_no_diagnostic_template_artifacts(&all);
                for rule in *rules {
                    let entry = format!("- `security.{category}.{rule}` — ");
                    assert!(
                        all.contains(&entry),
                        "missing {rule} in {category} list ({language}): {all}"
                    );
                }

                let short_line = format!("#allow<security.{category}>");
                let short = hover_markdown_at(&short_line, 0, 10, language).unwrap_or_else(|| {
                    panic!("missing short category hover for {category} in {language}")
                });
                assert_eq!(short, all);
            }
        }
    }

    #[test]
    fn benchmark_and_metadata_rule_hovers_use_category_specific_examples() {
        for language in ["en", "ru"] {
            let benchmark_line = "#allow<security.ipv4.benchmark>";
            let benchmark =
                hover_markdown_at(benchmark_line, 0, 10, language).expect("ipv4 benchmark hover");
            assert!(benchmark.contains("198.18.0.0/15"), "{benchmark}");
            assert!(!benchmark.contains("2001:2::/48"), "{benchmark}");
            assert!(!benchmark.contains("RFC 5180"), "{benchmark}");

            let ipv6_benchmark =
                hover_markdown_at("#allow<security.ipv6.benchmark>", 0, 10, language)
                    .expect("ipv6 benchmark hover");
            assert!(ipv6_benchmark.contains("2001:2::/48"), "{ipv6_benchmark}");
            assert!(
                !ipv6_benchmark.contains("198.18.0.0/15"),
                "{ipv6_benchmark}"
            );

            let relay = hover_markdown_at("#allow<security.ipv4.6to4_relay>", 0, 10, language)
                .expect("ipv4 6to4 relay hover");
            assert!(relay.contains("192.88.99.0/24"), "{relay}");
            assert!(!relay.contains("192.88.99.1"), "{relay}");

            let metadata = hover_markdown_at("#allow<security.ipv4.metadata>", 0, 10, language)
                .expect("ipv4 metadata hover");
            for address in [
                "169.254.169.254",
                "169.254.170.2",
                "100.100.100.200",
                "192.0.0.192",
            ] {
                assert!(
                    metadata.contains(address),
                    "missing {address} in {metadata}"
                );
            }
            assert!(metadata.contains("IMDS"), "{metadata}");
            assert!(metadata.contains("IAM"), "{metadata}");
            assert!(metadata.contains("SSRF"), "{metadata}");
            if language == "en" {
                assert!(metadata.contains("configuration"));
                assert!(metadata.contains("instance identity"));
                assert!(metadata.contains("temporary IAM credentials"));
            } else {
                assert!(metadata.contains("конфигурацию"));
                assert!(metadata.contains("идентификатор инстанса"));
                assert!(metadata.contains("временные IAM-токены"));
            }

            let coffee = hover_markdown_at("#allow<security.port.coffee>", 0, 10, language)
                .expect("coffee port hover");
            if language == "en" {
                assert!(coffee.contains("no real vulnerability"), "{coffee}");
                assert!(coffee.contains("easter egg"), "{coffee}");
            } else {
                assert!(coffee.contains("Реальной уязвимости нет"), "{coffee}");
                assert!(coffee.contains("пасхалка"), "{coffee}");
            }
        }
    }

    #[test]
    fn allow_directive_hover_is_localized() {
        let value =
            hover_markdown_at("#allow<security.cidr>\n", 0, 10, "ru").expect("category hover");

        assert_eq!(value.lines().next(), Some("security.cidr.all"));
        assert!(value.contains("- `security.cidr.any` — "));
        assert!(value.contains("Подсеть всего интернета"), "{value}");
        assert_no_diagnostic_template_artifacts(&value);
    }

    #[test]
    fn template_declarations_and_calls_do_not_show_hover() {
        let text = "Template Sword(name > string, dmg > int):\n    name name\n    damage dmg\n\nIron: Sword(\"Iron\", 5)\n";

        for (line, character) in [
            (0, 0),
            (0, 10),
            (0, 16),
            (0, 27),
            (4, 0),
            (4, 8),
            (4, 14),
        ] {
            assert!(
                hover_markdown_at(text, line, character, "en").is_none(),
                "unexpected template hover at {line}:{character}"
            );
        }
    }

    #[test]
    fn append_field_hover_shows_inherited_type_in_both_locales() {
        let text = "c > ipv6.port [2001:db8::1]:8080\n+c [2001:db8::1]:443\n";
        for language in ["en", "ru"] {
            let locale = load_locale(language);
            let hover = hover_markdown_at(text, 1, 1, language)
                .unwrap_or_else(|| panic!("missing append hover in {language}"));
            let expected_type_line = locale.hover_append_type_line.replacen("{}", "ipv6.port", 1);
            assert!(hover.contains(&expected_type_line), "{hover}");
            assert!(hover.contains("+c"), "{hover}");
        }
    }

    #[test]
    fn append_field_hover_explains_missing_declaration() {
        for language in ["en", "ru"] {
            let locale = load_locale(language);
            let hover = hover_markdown_at("+c [2001:db8::1]:443\n", 0, 1, language)
                .unwrap_or_else(|| panic!("missing append error hover in {language}"));
            let expected = locale.hover_append_not_found.replacen("{}", "c", 1);
            assert!(hover.contains(&expected), "{hover}");
        }
    }

    #[test]
    fn typed_info_hover_is_suppressed_by_error_or_warning_and_kept_for_valid_values() {
        let invalid_ipv4 = "A:\n    a > ipv4 1.1.1.1:Inf\n";
        assert!(hover_markdown_at(invalid_ipv4, 1, 14, "en").is_none());

        let loopback_v6 = "A:\n    a > ipv6 ::1\n";
        let hover = hover_markdown_at(loopback_v6, 1, 14, "en").expect("ipv6 loopback info");
        assert!(hover.contains("Loopback"), "{hover}");

        let unspecified = "A:\n    a > ipv4 0.0.0.0\n";
        assert!(hover_markdown_at(unspecified, 1, 14, "en").is_none());

        let valid_email = "A:\n    a > email test@gmail.com\n";
        let email = hover_markdown_at(valid_email, 1, 15, "en").expect("email info");
        assert!(email.contains("Email"), "{email}");
        assert!(email.contains("test"), "{email}");
        assert!(email.contains("gmail.com"), "{email}");

        let invalid_email = "A:\n    a > email test@gmail\n";
        assert!(hover_markdown_at(invalid_email, 1, 15, "en").is_none());

        let warned_port = "A:\n    a > port 27017\n";
        assert!(hover_markdown_at(warned_port, 1, 14, "en").is_none());

        let info_port = "A:\n    a > port 27015\n";
        let port = hover_markdown_at(info_port, 1, 14, "en").expect("valve port info");
        assert!(port.contains("Valve"), "{port}");
    }
}
