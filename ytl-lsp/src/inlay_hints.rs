use crate::code_lens::ProjectDocument;
use crate::cst_validator::offset_to_position;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use tower_lsp_server::ls_types::{
    InlayHint, InlayHintKind, InlayHintLabel, Position, Range, Uri,
};
use ytl_core::append;
use ytl_core::locales::{Locale, load_locale};
use ytl_core::symbols::{collect_all_blocks, get_fields_from_block};
use ytl_core::syntax::{SyntaxNode, YtlKind};
use ytl_core::utils::resolve_path;

#[allow(dead_code)]
pub fn get_inlay_hints(
    cst: &SyntaxNode,
    text: &str,
    range: Range,
    uri: &Uri,
    root_path: Option<&Path>,
) -> Vec<InlayHint> {
    let locale = load_locale("en");
    get_inlay_hints_in_project(cst, text, range, uri, root_path, &locale, "en", &[])
}

pub fn get_inlay_hints_in_project(
    cst: &SyntaxNode,
    text: &str,
    range: Range,
    uri: &Uri,
    root_path: Option<&Path>,
    locale: &Locale,
    language: &str,
    _open_documents: &[ProjectDocument],
) -> Vec<InlayHint> {
    let mut hints = Vec::new();
    let lines: Vec<&str> = text.lines().collect();

    let current_path = if let Some(path) = uri.to_file_path() {
        path.into_owned()
    } else {
        PathBuf::from(".")
    };
    let file_dir = current_path.parent().unwrap_or(Path::new("."));

    let all_blocks = collect_all_blocks(cst, text, uri, root_path);

    for node in cst.descendants() {
        // 1. РҐРРќРўР« Р”Р›РЇ РќРђРЎР›Р•Р”РћР’РђРќРРЇ (Р‘Р›РћРљР)
        if node.kind() == YtlKind::Block {
            // Р‘Р•Р Р•Рњ РџРћР—РР¦РР® РћРў РРњР•РќР Р‘Р›РћРљРђ (Р±РµР· Р»РёС€РЅРёС… РїРµСЂРµРЅРѕСЃРѕРІ СЃС‚СЂРѕРє)
            if let Some(first_name) = node
                .children_with_tokens()
                .filter_map(|el| el.into_token())
                .find(|t| t.kind() == YtlKind::BlockName)
            {
                let name_pos = offset_to_position(text, first_name.text_range().start());
                if name_pos.line < range.start.line || name_pos.line > range.end.line {
                    continue;
                }

                if let Some(parents_node) =
                    node.children().find(|n| n.kind() == YtlKind::BlockParents)
                {
                    let parent_names = ytl_core::symbols::get_parents(&parents_node);
                    if parent_names.is_empty() {
                        continue;
                    }

                    let mut inherited_fields = Vec::new();
                    let mut seen_fields = HashSet::new();

                    for parent_name in &parent_names {
                        if let Some(parent_block) = all_blocks.get(parent_name) {
                            for (name, _) in get_fields_from_block(parent_block) {
                                if seen_fields.insert(name.clone()) {
                                    inherited_fields.push(name);
                                }
                            }
                        }
                    }

                    if inherited_fields.is_empty() {
                        continue;
                    }

                    let max_fields = 4;
                    let total = inherited_fields.len();

                    let hint_text = if total > max_fields {
                        let visible = &inherited_fields[0..max_fields];
                        let remaining = total - max_fields;
                        format!("[{}, ... +{}]", visible.join(", "), remaining)
                    } else {
                        format!("[{}]", inherited_fields.join(", "))
                    };

                    let line_text = lines.get(name_pos.line as usize).unwrap_or(&"");
                    let end_char = line_text.trim_end().encode_utf16().count() as u32;

                    hints.push(InlayHint {
                        position: Position {
                            line: name_pos.line,
                            character: end_char,
                        },
                        label: InlayHintLabel::String(hint_text),
                        kind: Some(InlayHintKind::TYPE),
                        text_edits: None,
                        tooltip: None,
                        padding_left: Some(true),
                        padding_right: Some(false),
                        data: None,
                    });
                }
            }
        }

        // 2. Inlay hints for Include dependencies
        if node.kind() == YtlKind::Field {
            // Keep field-name positions aligned with Include lines
            if let Some(name_token) = node
                .children_with_tokens()
                .filter_map(|el| el.into_token())
                .find(|t| t.kind() == YtlKind::FieldName)
            {
                let name = name_token.text().trim();
                let name_pos = offset_to_position(text, name_token.text_range().start());

                if name_pos.line < range.start.line || name_pos.line > range.end.line {
                    continue;
                }

                if name == "Include" {
                    let values: Vec<String> = node
                        .children_with_tokens()
                        .filter_map(|el| el.into_token())
                        .filter(|t| t.kind() == YtlKind::FieldValue)
                        .map(|t| t.text().trim().to_string())
                        .collect();

                    let combined_val = values.join("");

                    if !combined_val.is_empty() {
                        let mut items = Vec::new();

                        for part in combined_val.split(',') {
                            let part = part.trim();
                            if part.is_empty() {
                                continue;
                            }

                            let part = part.trim_matches('"');
                            let rel_path = part.strip_prefix("ytl://").unwrap_or(part);
                            let target_path = resolve_path(rel_path, file_dir, root_path);

                            if let Some((_content, syntax_node)) =
                                ytl_core::utils::read_ytl_file(&target_path)
                            {
                                for child in syntax_node.descendants() {
                                    if child.kind() == YtlKind::Block {
                                        if let Some(b_name) = child
                                            .children_with_tokens()
                                            .filter_map(|el| el.into_token())
                                            .find(|t| t.kind() == YtlKind::BlockName)
                                            .map(|t| t.text().trim().to_string())
                                        {
                                            items.push(b_name);
                                        }
                                    }
                                }
                            }
                        }

                        if !items.is_empty() {
                            let max_items = 5;
                            let total_items = items.len();
                            let display_items: Vec<String> = if total_items > max_items {
                                let mut visible = items[0..max_items].to_vec();
                                let remaining = total_items - max_items;
                                visible.push(format!("... +{}", remaining));
                                visible
                            } else {
                                items
                            };

                            let hint_text = format!(": [{}]", display_items.join(", "));
                            let line_text = lines.get(name_pos.line as usize).unwrap_or(&"");
                            let end_char = line_text.trim_end().encode_utf16().count() as u32;

                            hints.push(InlayHint {
                                position: Position {
                                    line: name_pos.line,
                                    character: end_char,
                                },
                                label: InlayHintLabel::String(hint_text),
                                kind: Some(InlayHintKind::TYPE),
                                text_edits: None,
                                tooltip: None,
                                padding_left: Some(true),
                                padding_right: Some(false),
                                data: None,
                            });
                        }
                    }
                    continue;
                }
            }
        }
    }

    hints.extend(append_hints(cst, text, range, locale, language));
    hints
}

fn append_hints(
    cst: &SyntaxNode,
    text: &str,
    range: Range,
    locale: &Locale,
    language: &str,
) -> Vec<InlayHint> {
    let lines: Vec<&str> = text.lines().collect();
    let mut hints = Vec::new();
    let blocks_by_name = collect_blocks_by_name(cst);

    for declaration in cst
        .descendants()
        .filter(|node| node.kind() == YtlKind::Field)
    {
        let Some(name) = append::field_name(&declaration) else {
            continue;
        };
        if name.starts_with('+') || name.starts_with('-') {
            continue;
        }
        let type_name = append::field_explicit_type(&declaration);
        let Some(parent) = declaration.parent() else {
            continue;
        };
        let (appends, removals) =
            collect_declaration_mutations(&parent, &name, &blocks_by_name);
        let append_count: usize = appends
            .iter()
            .map(append::mutation_element_count)
            .sum();
        let remove_count: usize = removals
            .iter()
            .map(append::mutation_element_count)
            .sum();
        if append_count == 0 && remove_count == 0 {
            continue;
        }

        let declaration_line = offset_to_position(text, declaration.text_range().start()).line;
        if line_in_range(declaration_line, range) {
            let line_text = lines.get(declaration_line as usize).unwrap_or(&"");
            let end_char = line_text.trim_end().encode_utf16().count() as u32;
            let hints_for_counts = [('+', append_count), ('-', remove_count)];
            for (sign, count) in hints_for_counts {
                if count == 0 {
                    continue;
                }
                hints.push(InlayHint {
                    position: Position {
                        line: declaration_line,
                        character: end_char,
                    },
                    label: InlayHintLabel::String(append_count_label(
                        sign, count, locale, language,
                    )),
                    kind: Some(InlayHintKind::TYPE),
                    text_edits: None,
                    tooltip: None,
                    padding_left: Some(true),
                    padding_right: Some(false),
                    data: None,
                });
            }
        }

        let Some(type_name) = type_name else {
            continue;
        };
        for append_node in &appends {
            if append::field_explicit_type(append_node).is_some() {
                continue;
            }
            let Some(name_token) = append_node
                .children_with_tokens()
                .filter_map(|element| element.into_token())
                .find(|token| token.kind() == YtlKind::FieldName)
            else {
                continue;
            };
            let name_pos = offset_to_position(text, name_token.text_range().start());
            if !line_in_range(name_pos.line, range) {
                continue;
            }
            let hint_pos = offset_to_position(text, name_token.text_range().end());
            hints.push(InlayHint {
                position: hint_pos,
                label: InlayHintLabel::String(format!("> {}", type_name)),
                kind: Some(InlayHintKind::TYPE),
                text_edits: None,
                tooltip: None,
                padding_left: Some(true),
                padding_right: Some(false),
                data: None,
            });
        }
    }

    hints
}

fn collect_blocks_by_name(cst: &SyntaxNode) -> Vec<(String, SyntaxNode)> {
    cst.descendants()
        .filter(|node| node.kind() == YtlKind::Block)
        .filter_map(|block| {
            let name = block_name(&block)?;
            Some((name, block))
        })
        .collect()
}

fn block_name(block: &SyntaxNode) -> Option<String> {
    block
        .children_with_tokens()
        .filter_map(|element| element.into_token())
        .find(|token| token.kind() == YtlKind::BlockName)
        .map(|token| token.text().trim().to_string())
        .filter(|name| !name.is_empty())
}

fn block_parents(block: &SyntaxNode) -> Vec<String> {
    block
        .children()
        .find(|child| child.kind() == YtlKind::BlockParents)
        .map(|parents| ytl_core::symbols::get_parents(&parents))
        .unwrap_or_default()
}

fn direct_scope_declares(scope: &SyntaxNode, base_name: &str) -> bool {
    scope.children().any(|child| {
        matches!(child.kind(), YtlKind::Field | YtlKind::ConstKeyword)
            && append::field_name(&child).as_deref() == Some(base_name)
    })
}

fn collect_scope_mutations(
    scope: &SyntaxNode,
    base_name: &str,
    check_declaration: bool,
    appends: &mut Vec<SyntaxNode>,
    removals: &mut Vec<SyntaxNode>,
) {
    if check_declaration && direct_scope_declares(scope, base_name) {
        return;
    }
    for child in scope.children() {
        if child.kind() != YtlKind::Field {
            continue;
        }
        if append::append_base_name(&child).as_deref() == Some(base_name) {
            appends.push(child);
        } else if append::remove_base_name(&child).as_deref() == Some(base_name) {
            removals.push(child);
        }
    }
}

fn collect_declaration_mutations(
    parent: &SyntaxNode,
    base_name: &str,
    blocks_by_name: &[(String, SyntaxNode)],
) -> (Vec<SyntaxNode>, Vec<SyntaxNode>) {
    let mut appends = Vec::new();
    let mut removals = Vec::new();

    collect_scope_mutations(parent, base_name, false, &mut appends, &mut removals);
    if parent.kind() != YtlKind::Block {
        return (appends, removals);
    }

    for realm in parent
        .children()
        .filter(|child| child.kind() == YtlKind::Realm)
    {
        collect_scope_mutations(&realm, base_name, true, &mut appends, &mut removals);
    }

    if let Some(parent_name) = block_name(parent) {
        let mut visited = HashSet::new();
        visited.insert(parent_name.clone());
        collect_inherited_mutations(
            &parent_name,
            base_name,
            blocks_by_name,
            &mut visited,
            &mut appends,
            &mut removals,
        );
    }

    (appends, removals)
}

fn collect_inherited_mutations(
    parent_name: &str,
    base_name: &str,
    blocks_by_name: &[(String, SyntaxNode)],
    visited: &mut HashSet<String>,
    appends: &mut Vec<SyntaxNode>,
    removals: &mut Vec<SyntaxNode>,
) {
    for (child_name, block) in blocks_by_name {
        if visited.contains(child_name)
            || !block_parents(block).iter().any(|name| name == parent_name)
        {
            continue;
        }
        visited.insert(child_name.clone());
        if direct_scope_declares(block, base_name) {
            continue;
        }

        collect_scope_mutations(block, base_name, false, appends, removals);
        for realm in block
            .children()
            .filter(|child| child.kind() == YtlKind::Realm)
        {
            collect_scope_mutations(&realm, base_name, true, appends, removals);
        }
        collect_inherited_mutations(
            child_name,
            base_name,
            blocks_by_name,
            visited,
            appends,
            removals,
        );
    }
}

fn line_in_range(line: u32, range: Range) -> bool {
    line >= range.start.line && line <= range.end.line
}

fn append_count_label(sign: char, count: usize, locale: &Locale, language: &str) -> String {
    let template = if language.eq_ignore_ascii_case("ru") {
        let mod10 = count % 10;
        let mod100 = count % 100;
        if mod10 == 1 && mod100 != 11 {
            &locale.inlay_append_one
        } else if (2..=4).contains(&mod10) && !(12..=14).contains(&mod100) {
            &locale.inlay_append_few
        } else {
            &locale.inlay_append_many
        }
    } else if count == 1 {
        &locale.inlay_append_one
    } else {
        &locale.inlay_append_many
    };

    let rendered = template.replacen("{}", &count.to_string(), 1);
    if sign == '-' {
        rendered.replacen('+', "-", 1)
    } else {
        rendered
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ytl_core::cst_parser::parse_to_cst;
    use ytl_core::lexer::tokenize;

    fn full_range(last_line: u32) -> Range {
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: last_line,
                character: 0,
            },
        }
    }

    fn hint_label(hint: &InlayHint) -> &str {
        match &hint.label {
            InlayHintLabel::String(label) => label,
            _ => "",
        }
    }

    fn hints_with_language(text: &str, range: Range, language: &str) -> Vec<InlayHint> {
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        let uri: Uri = "file:///tmp/append_inlay.ytl".parse().unwrap();
        let locale = load_locale(language);
        get_inlay_hints_in_project(&cst, text, range, &uri, None, &locale, language, &[])
    }

    #[test]
    fn append_lines_emit_count_and_inherited_type_hints_in_both_locales() {
        let text = "c > ipv6.port [2001:db8:85a3::8a2e:370:7334]:8080\n+c [2001:db8::1]:443\n";
        for (language, expected_count) in [("en", "+1 element"), ("ru", "+1 элемент")] {
            let hints = hints_with_language(text, full_range(20), language);
            let labels: Vec<_> = hints.iter().map(hint_label).collect();
            assert!(
                labels.iter().all(|label| !label.contains(":[+")),
                "legacy hint labels must be removed: {labels:?}"
            );

            let declaration_hint = hints
                .iter()
                .find(|hint| hint.position.line == 0 && hint_label(hint).starts_with('+'))
                .unwrap_or_else(|| panic!("missing declaration hint in {language}: {hints:?}"));
            assert_eq!(hint_label(declaration_hint), expected_count);
            assert_eq!(declaration_hint.padding_left, Some(true));

            let append_hint = hints
                .iter()
                .find(|hint| hint.position.line == 1 && hint_label(hint) == "> ipv6.port")
                .unwrap_or_else(|| panic!("missing append type hint in {language}: {hints:?}"));
            assert_eq!(append_hint.position.character, 2);
            assert_eq!(append_hint.kind, Some(InlayHintKind::TYPE));
        }
    }

    #[test]
    fn russian_append_count_hint_uses_correct_plural_form() {
        for (count, expected) in [
            (1, "+1 элемент"),
            (2, "+2 элемента"),
            (5, "+5 элементов"),
            (11, "+11 элементов"),
            (21, "+21 элемент"),
        ] {
            let mut text = String::from("c > ipv6.port [2001:db8::1]:8080\n");
            for _ in 0..count {
                text.push_str("+c [2001:db8::1]:443\n");
            }
            let hints = hints_with_language(&text, full_range(100), "ru");
            let declaration_hint = hints
                .iter()
                .find(|hint| hint.position.line == 0 && hint_label(hint).starts_with('+'))
                .unwrap_or_else(|| panic!("missing declaration hint for {count}: {hints:?}"));
            assert_eq!(hint_label(declaration_hint), expected);
            assert_eq!(
                hints
                    .iter()
                    .filter(|hint| hint_label(hint) == "> ipv6.port")
                    .count(),
                count
            );
        }
    }

    #[test]
    fn append_hints_are_filtered_by_requested_range() {
        let text = "c > ipv6.port [2001:db8::1]:8080\n+c [2001:db8::1]:443\n";
        let hints = hints_with_language(
            text,
            Range {
                start: Position {
                    line: 1,
                    character: 0,
                },
                end: Position {
                    line: 1,
                    character: 30,
                },
            },
            "en",
        );
        assert_eq!(hints.len(), 1, "hints: {hints:?}");
        assert_eq!(hint_label(&hints[0]), "> ipv6.port");
        assert_eq!(hints[0].position.line, 1);
    }

    #[test]
    fn array_mutations_emit_signed_count_hints_in_both_locales() {
        let text = concat!(
            "Merge:\n",
            "    INT [1, 24, 366, 54]\n",
            "    FLOAT [23.21, 324.2, 11.1]\n",
            "    +INT [3]\n",
            "    -FLOAT [11.1]\n",
        );
        for (language, plus, minus) in [
            ("en", "+1 element", "-1 element"),
            ("ru", "+1 элемент", "-1 элемент"),
        ] {
            let hints = hints_with_language(text, full_range(10), language);
            let labels: Vec<_> = hints.iter().map(hint_label).collect();
            assert_eq!(hints.len(), 2, "unexpected hints in {language}: {hints:?}");
            let plus_hint = hints
                .iter()
                .find(|hint| hint.position.line == 1)
                .unwrap_or_else(|| panic!("missing plus hint in {language}: {hints:?}"));
            let minus_hint = hints
                .iter()
                .find(|hint| hint.position.line == 2)
                .unwrap_or_else(|| panic!("missing minus hint in {language}: {hints:?}"));
            assert_eq!(hint_label(plus_hint), plus, "labels: {labels:?}");
            assert_eq!(hint_label(minus_hint), minus, "labels: {labels:?}");
        }
    }

    #[test]
    fn array_mutation_hints_count_elements_and_ignore_empty_removals() {
        let text = concat!(
            "Merge:\n",
            "    INT [1, 24, 366, 54]\n",
            "    FLOAT [23.21, 324.2, 11.1]\n",
            "    +INT [3, 2, 1]\n",
            "    -FLOAT []\n",
        );
        for (language, plus) in [("en", "+3 elements"), ("ru", "+3 элемента")] {
            let hints = hints_with_language(text, full_range(10), language);
            assert_eq!(
                hints.len(),
                1,
                "empty removal must not produce a hint in {language}: {hints:?}"
            );
            assert_eq!(hints[0].position.line, 1);
            assert_eq!(hint_label(&hints[0]), plus);
        }
    }

    #[test]
    fn realm_array_mutations_show_hints_on_base_declaration() {
        let text = concat!(
            "Boss:\n",
            "    INT [1, 24, 366, 54]\n",
            "    FLOAT [23.21, 324.2, 11.1]\n",
            "    Realm \"Hard\":\n",
            "        +INT [3, 2, 14]\n",
            "        -FLOAT [11.1, 23.21]\n",
        );
        for (language, plus, minus) in [
            ("en", "+3 elements", "-2 elements"),
            ("ru", "+3 элемента", "-2 элемента"),
        ] {
            let hints = hints_with_language(text, full_range(10), language);
            assert_eq!(
                hints.len(),
                2,
                "unexpected hints in {language}: {hints:?}"
            );
            let plus_hint = hints
                .iter()
                .find(|hint| hint.position.line == 1)
                .unwrap_or_else(|| panic!("missing plus hint in {language}: {hints:?}"));
            let minus_hint = hints
                .iter()
                .find(|hint| hint.position.line == 2)
                .unwrap_or_else(|| panic!("missing minus hint in {language}: {hints:?}"));
            assert_eq!(hint_label(plus_hint), plus, "hints: {hints:?}");
            assert_eq!(hint_label(minus_hint), minus, "hints: {hints:?}");
        }
    }

    #[test]
    fn inherited_array_mutations_show_hints_on_base_declaration() {
        let text = concat!(
            "Merge:\n",
            "    INT [1, 24, 366, 54]\n",
            "    FLOAT [23.21, 324.2, 11.1]\n",
            "    TEST_INT [2, 1, 765]\n",
            "\n",
            "    Realm \"C\":\n",
            "        +INT [3, 2, 14, 12]\n",
            "        -FLOAT [11.1]\n",
            "\n",
            "MergeTEST{Merge}:\n",
            "    +TEST_INT [3, 2, 1]\n",
        );
        for (language, int, float, test_int) in [
            ("en", "+4 elements", "-1 element", "+3 elements"),
            ("ru", "+4 элемента", "-1 элемент", "+3 элемента"),
        ] {
            let hints: Vec<_> = hints_with_language(text, full_range(15), language)
                .into_iter()
                .filter(|hint| {
                    let label = hint_label(hint);
                    label.starts_with('+') || label.starts_with('-')
                })
                .collect();
            assert_eq!(
                hints.len(),
                3,
                "unexpected hints in {language}: {hints:?}"
            );
            let label_for = |line: u32| {
                hints
                    .iter()
                    .find(|hint| hint.position.line == line)
                    .map(hint_label)
                    .unwrap_or_else(|| {
                        panic!("missing hint on line {line} in {language}: {hints:?}")
                    })
            };
            assert_eq!(label_for(1), int, "hints: {hints:?}");
            assert_eq!(label_for(2), float, "hints: {hints:?}");
            assert_eq!(label_for(3), test_int, "hints: {hints:?}");
        }
    }

    #[test]
    fn child_redeclaration_does_not_add_mutations_to_parent_hint() {
        let text = concat!(
            "Base:\n",
            "    INT [1, 2]\n",
            "Child{Base}:\n",
            "    INT [5]\n",
            "    +INT [3]\n",
        );
        let hints = hints_with_language(text, full_range(10), "en");
        assert!(
            hints.iter().all(|hint| hint.position.line != 1),
            "parent declaration must not receive child mutation hint: {hints:?}"
        );
        let child_hint = hints
            .iter()
            .find(|hint| hint.position.line == 3 && hint_label(hint).starts_with('+'))
            .unwrap_or_else(|| panic!("missing child declaration hint: {hints:?}"));
        assert_eq!(hint_label(child_hint), "+1 element");
    }

    #[test]
    fn untyped_declaration_still_gets_append_count_hint() {
        let text = "c 10.0.0.1\n+c 10.0.0.2\n";
        let hints = hints_with_language(text, full_range(10), "en");
        assert_eq!(hints.len(), 1, "hints: {hints:?}");
        assert_eq!(hint_label(&hints[0]), "+1 element");
    }

    #[test]
    fn template_arguments_do_not_emit_parameter_hints() {
        let text = "Template Router(\n    ip > ipv4,\n    port > port,\n):\n    name x\n\nCvs: Router(\n    1.1.1.1,\n    8080,\n)\n";
        let hints = hints_with_language(text, full_range(20), "en");

        assert!(hints.is_empty(), "unexpected template hints: {hints:?}");
    }
}
