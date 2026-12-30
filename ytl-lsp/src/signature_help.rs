use std::path::{Path, PathBuf};

use tower_lsp_server::ls_types::{
    Documentation, MarkupContent, MarkupKind, ParameterInformation, ParameterLabel, Position,
    SignatureHelp, SignatureInformation, Uri,
};
use ytl_core::locales::Locale;
use ytl_core::syntax::{SyntaxNode, YtlKind};
use ytl_core::templates::{self, TemplateInfo};

fn byte_offset(text: &str, position: Position) -> Option<usize> {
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
    let line_text = text[line_start..line_end]
        .strip_suffix('\r')
        .unwrap_or(&text[line_start..line_end]);

    let mut utf16 = 0u32;
    for (index, ch) in line_text.char_indices() {
        if utf16 >= position.character {
            return Some(line_start + index);
        }
        utf16 += ch.len_utf16() as u32;
    }

    Some(line_start + line_text.len())
}

fn find_call_context(text: &str, cursor: usize) -> Option<(String, usize)> {
    let mut stack: Vec<usize> = Vec::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut line_comment = false;
    let mut block_comment = false;

    let mut iter = text[..cursor.min(text.len())].char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        if line_comment {
            if ch == '\n' {
                line_comment = false;
            }
            continue;
        }
        if block_comment {
            if ch == '*' && iter.peek().is_some_and(|(_, next)| *next == '/') {
                iter.next();
                block_comment = false;
            }
            continue;
        }
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }

        match ch {
            '"' | '\'' => quote = Some(ch),
            '#' if idx == 0
                || text[..idx]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_whitespace) =>
            {
                line_comment = true;
            }
            '/' if iter.peek().is_some_and(|(_, next)| *next == '/') => {
                iter.next();
                line_comment = true;
            }
            '/' if iter.peek().is_some_and(|(_, next)| *next == '*') => {
                iter.next();
                block_comment = true;
            }
            '(' => stack.push(idx),
            ')' => {
                stack.pop();
            }
            _ => {}
        }
    }

    let open = *stack.last()?;
    let before = text[..open].trim_end();
    let name_end = before.len();
    let name_start = before
        .char_indices()
        .rev()
        .take_while(|(_, ch)| ch.is_alphanumeric() || *ch == '_')
        .last()
        .map(|(idx, _)| idx)
        .unwrap_or(name_end);
    if name_start == name_end {
        return None;
    }

    let name = before[name_start..].to_string();
    let before_name = before[..name_start].trim_end();
    if before_name
        .split_whitespace()
        .last()
        .is_some_and(|word| word == "Template")
    {
        return None;
    }

    Some((name, open + 1))
}

fn split_arguments(text: &str, start: usize, cursor: usize) -> Vec<String> {
    let mut args = Vec::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut parens = 0usize;
    let mut brackets = 0usize;
    let mut braces = 0usize;
    let mut segment_start = start;

    for (idx, ch) in text[start.min(text.len())..cursor.min(text.len())]
        .char_indices()
        .map(|(idx, ch)| (start + idx, ch))
    {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }

        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => parens += 1,
            ')' => parens = parens.saturating_sub(1),
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            '{' => braces += 1,
            '}' => braces = braces.saturating_sub(1),
            ',' if parens == 0 && brackets == 0 && braces == 0 => {
                args.push(text[segment_start..idx].trim().to_string());
                segment_start = idx + 1;
            }
            _ => {}
        }
    }

    args.push(
        text[segment_start.min(text.len())..cursor.min(text.len())]
            .trim()
            .to_string(),
    );
    args
}

fn type_description(ty: Option<&str>, locale: &Locale) -> String {
    match ty {
        None => locale.signature_help_untyped.clone(),
        Some(name) => match name.to_ascii_lowercase().as_str() {
            "string" => locale.template_type_string.clone(),
            "int" => locale.template_type_int.clone(),
            "float" => locale.template_type_float.clone(),
            "bool" => locale.template_type_bool.clone(),
            "range" => locale.template_type_range.clone(),
            "percentage" => locale.template_type_percentage.clone(),
            "vec2" => locale.template_type_vec2.clone(),
            "vec3" => locale.template_type_vec3.clone(),
            "ipv4" => locale.strict_type_ipv4.clone(),
            "ipv4.port" => locale.strict_type_ipv4_port.clone(),
            "ipv6" => locale.strict_type_ipv6.clone(),
            "ipv6.port" => locale.strict_type_ipv6_port.clone(),
            "cidr" => locale.strict_type_cidr.clone(),
            "cidr.port" => locale.strict_type_cidr_port.clone(),
            "mac" => locale.strict_type_mac.clone(),
            "uuid" => locale.strict_type_uuid.clone(),
            "port" => locale.strict_type_port.clone(),
            "email" => locale.strict_type_email.clone(),
            "url" => locale.strict_type_url.clone(),
            "regex" => locale.strict_type_regex.clone(),
            _ => name.to_string(),
        },
    }
}

fn contains_identifier(text: &str, ident: &str) -> bool {
    let mut current = String::new();
    for ch in text.chars().chain(std::iter::once(' ')) {
        if ch.is_alphanumeric() || ch == '_' {
            current.push(ch);
        } else {
            if current == ident {
                return true;
            }
            current.clear();
        }
    }
    false
}

fn parameter_body_fields(info: &TemplateInfo, param: &str) -> Vec<(String, String)> {
    let mut fields = Vec::new();

    for field in info
        .node
        .descendants()
        .filter(|node| node.kind() == YtlKind::Field)
    {
        if templates::nearest_template(&field).as_ref() != Some(&info.node) {
            continue;
        }

        let Some(name) = field
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .find(|token| token.kind() == YtlKind::FieldName)
            .map(|token| token.text().trim().to_string())
        else {
            continue;
        };

        let values = field
            .children_with_tokens()
            .filter_map(|element| element.into_token())
            .filter(|token| matches!(token.kind(), YtlKind::FieldValue | YtlKind::Reference))
            .map(|token| token.text().trim().to_string())
            .collect::<Vec<_>>()
            .join(" ");

        let used = param
            .split('~')
            .map(str::trim)
            .any(|part| contains_identifier(&values, part));
        if used {
            fields.push((name, values));
        }
    }

    fields
}

fn parameter_documentation(info: &TemplateInfo, index: usize, locale: &Locale) -> Documentation {
    let param = info.params.get(index).cloned().unwrap_or_default();
    let ty = info.param_type(index);
    let type_name = ty.unwrap_or("untyped");
    let description = type_description(ty, locale);

    let mut value = locale
        .signature_help_param_type
        .replacen("{}", type_name, 1)
        .replacen("{}", &description, 1);

    let fields = parameter_body_fields(info, &param);
    if fields.is_empty() {
        value.push_str("\n\n");
        value.push_str(&locale.signature_help_not_used);
    } else {
        value.push_str("\n\n");
        value.push_str(&locale.signature_help_used_fields);
        for (field_name, field_value) in fields {
            value.push('\n');
            let line = if field_name == field_value {
                locale
                    .signature_help_field_same
                    .replacen("{}", &field_name, 1)
            } else {
                locale
                    .signature_help_field
                    .replacen("{}", &field_name, 1)
                    .replacen("{}", &field_value, 1)
            };
            value.push_str(&line);
        }
    }

    Documentation::MarkupContent(MarkupContent {
        kind: MarkupKind::Markdown,
        value,
    })
}

fn build_signature(
    info: &TemplateInfo,
    active_parameter: u32,
    locale: &Locale,
) -> SignatureInformation {
    let mut label = locale.signature_help_prefix.replacen("{}", &info.name, 1);
    let mut parameters = Vec::new();

    for index in 0..info.params.len() {
        let part = info.param_label(index);
        let start = label.encode_utf16().count() as u32;
        label.push_str(&part);
        let end = label.encode_utf16().count() as u32;

        parameters.push(ParameterInformation {
            label: ParameterLabel::LabelOffsets([start, end]),
            documentation: Some(parameter_documentation(info, index, locale)),
        });

        if index + 1 < info.params.len() {
            label.push_str(", ");
        }
    }
    label.push(')');

    SignatureInformation {
        label,
        documentation: None,
        parameters: Some(parameters),
        active_parameter: Some(active_parameter),
    }
}

fn choose_active_signature(
    candidates: &[TemplateInfo],
    args: &[String],
    active_parameter: usize,
) -> usize {
    let mut best = 0usize;
    let mut best_score = isize::MIN;

    for (index, info) in candidates.iter().enumerate() {
        let mut score = 0isize;

        if info.params.len() == args.len() {
            score += 4;
        } else if info.params.len() > active_parameter {
            score += 1;
        } else {
            score -= 4;
        }

        for (arg_index, arg) in args.iter().enumerate().take(info.params.len()) {
            if arg.is_empty() {
                continue;
            }
            let ty = info.param_type(arg_index);
            if templates::type_matches(arg, ty) {
                score += match ty {
                    None => 1,
                    Some(_) => 3,
                };
            } else {
                score -= 2;
            }
        }

        if score > best_score {
            best_score = score;
            best = index;
        }
    }

    best
}

#[cfg(test)]
pub fn get_signature_help(
    cst: &SyntaxNode,
    text: &str,
    position: Position,
    locale: &Locale,
) -> Option<SignatureHelp> {
    get_signature_help_with_templates(
        text,
        position,
        locale,
        templates::collect_templates(cst),
    )
}

pub fn get_signature_help_with_includes(
    cst: &SyntaxNode,
    text: &str,
    position: Position,
    uri: &Uri,
    root_path: Option<&Path>,
    locale: &Locale,
) -> Option<SignatureHelp> {
    let file_dir = if let Some(path) = uri.to_file_path() {
        path.parent().unwrap_or(Path::new(".")).to_path_buf()
    } else {
        PathBuf::from(".")
    };
    get_signature_help_with_templates(
        text,
        position,
        locale,
        templates::collect_templates_with_includes(cst, &file_dir, root_path),
    )
}

fn get_signature_help_with_templates(
    text: &str,
    position: Position,
    locale: &Locale,
    templates: std::collections::HashMap<String, Vec<TemplateInfo>>,
) -> Option<SignatureHelp> {
    let cursor = byte_offset(text, position)?;
    let (name, args_start) = find_call_context(text, cursor)?;

    let candidates = templates.get(&name)?;
    if candidates.is_empty() {
        return None;
    }

    let args = split_arguments(text, args_start, cursor);
    let active_parameter = args.len().saturating_sub(1);
    let active_signature = choose_active_signature(candidates, &args, active_parameter);

    let signatures = candidates
        .iter()
        .map(|info| build_signature(info, active_parameter as u32, locale))
        .collect::<Vec<_>>();

    Some(SignatureHelp {
        signatures,
        active_signature: Some(active_signature as u32),
        active_parameter: Some(active_parameter as u32),
    })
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

    fn end_position(text: &str) -> Position {
        let line = text.lines().count().saturating_sub(1) as u32;
        let line_text = text.lines().last().unwrap_or("");
        Position {
            line,
            character: line_text.encode_utf16().count() as u32,
        }
    }

    #[test]
    fn one_line_call_highlights_comma_separated_parameter() {
        let text = "Template WebNode(node_name > string, ip > ipv4, listen_port > port):\n    name node_name\n    address ip\nNode: WebNode(\"n\", ";
        let cst = parse(text);
        let help = get_signature_help(&cst, text, end_position(text), &load_locale("en"))
            .expect("signature help");

        assert_eq!(help.active_parameter, Some(1));
        assert_eq!(help.active_signature, Some(0));
        assert_eq!(help.signatures.len(), 1);
        assert!(help.signatures[0].label.contains("ip > ipv4"));

        let params = help.signatures[0].parameters.as_ref().unwrap();
        match params[1].documentation.as_ref().unwrap() {
            Documentation::MarkupContent(content) => {
                assert!(content.value.contains("IPv4"));
                assert!(content.value.contains("address"));
            }
            _ => panic!("expected markdown documentation"),
        }
    }

    #[test]
    fn cursor_moves_between_filled_arguments_update_active_parameter() {
        let text = "Template CreateSword(name > string, dmg > range, count > int):\n    name name\n    damage dmg\n\nCxs: CreateSword(\"x\", 1~10, 1)";
        let cst = parse(text);
        let locale = load_locale("en");

        for (character, expected_parameter) in [(18, 0), (23, 1), (28, 2)] {
            let help = get_signature_help(&cst, text, Position { line: 4, character }, &locale)
                .expect("signature help inside filled call");

            assert_eq!(
                help.active_parameter,
                Some(expected_parameter),
                "cursor at character {character}"
            );
            assert_eq!(help.active_signature, Some(0));
            assert!(help.signatures[0].label.contains("CreateSword("));
        }
    }

    #[test]
    fn empty_parentheses_activate_first_parameter() {
        let text =
            "Template CreateSword(name > string, dmg > int):\n    name name\n\nCxs: CreateSword()";
        let cst = parse(text);
        let help = get_signature_help(
            &cst,
            text,
            Position {
                line: 3,
                character: 17,
            },
            &load_locale("en"),
        )
        .expect("signature help inside empty parentheses");

        assert_eq!(help.active_parameter, Some(0));
        assert_eq!(help.active_signature, Some(0));
        assert!(help.signatures[0].label.contains("name > string"));
    }

    #[test]
    fn overloads_are_all_returned_and_selected_by_argument_type() {
        let text = "Template T(x > int):\n    name x\nTemplate T(x > string):\n    name x\nCall: T(\"abc\"";
        let cst = parse(text);
        let help = get_signature_help(&cst, text, end_position(text), &load_locale("en"))
            .expect("signature help");

        assert_eq!(help.signatures.len(), 2);
        assert_eq!(help.active_signature, Some(1));
    }

    #[test]
    fn multiline_call_and_quoted_commas_are_handled() {
        let text = "Template Pair(left > string, right > int):\n    name left\n    damage right\nCall: Pair(\n    \"a,b\",\n    ";
        let cst = parse(text);
        let help = get_signature_help(&cst, text, end_position(text), &load_locale("en"))
            .expect("signature help");

        assert_eq!(help.active_parameter, Some(1));
        assert!(help.signatures[0].label.contains("right > int"));
    }

    #[test]
    fn signature_label_and_parameter_documentation_are_present() {
        let text = "Template Connect(ip > ipv4, name > string):\n    address ip\n    label name\n\nC: Connect(0.0.0.0, ";
        let cst = parse(text);
        let help = get_signature_help(&cst, text, end_position(text), &load_locale("en"))
            .expect("signature help");

        assert_eq!(help.active_parameter, Some(1));
        let signature = &help.signatures[0];
        assert!(
            signature.documentation.is_none(),
            "signature documentation must not duplicate the label"
        );

        let params = signature.parameters.as_ref().expect("parameters");
        assert_eq!(params.len(), 2);
        for param in params {
            assert!(
                param.documentation.is_some(),
                "each parameter must have documentation"
            );
        }

        match &params[0].label {
            ParameterLabel::LabelOffsets([start, end]) => {
                let utf16 = signature.label.encode_utf16().collect::<Vec<_>>();
                let slice = String::from_utf16(&utf16[*start as usize..*end as usize]).unwrap();
                assert_eq!(
                    slice, "ip > ipv4",
                    "label offsets must select the parameter"
                );
            }
            _ => panic!("expected label offsets for bold highlighting"),
        }

        match params[0].documentation.as_ref().unwrap() {
            Documentation::MarkupContent(content) => {
                assert!(content.value.contains("IPv4"), "{}", content.value);
                assert!(content.value.contains("address"), "{}", content.value);
            }
            _ => panic!("expected markdown documentation"),
        }
    }

    #[test]
    fn self_mapped_body_field_is_not_repeated_in_parameter_documentation() {
        let text = "Template Weapon(C > bool):\n    C C\n\nCall: Weapon(@true";
        let cst = parse(text);
        for language in ["en", "ru"] {
            let help = get_signature_help(&cst, text, end_position(text), &load_locale(language))
                .expect("signature help");
            let params = help.signatures[0].parameters.as_ref().unwrap();
            match params[0].documentation.as_ref().unwrap() {
                Documentation::MarkupContent(content) => {
                    assert!(content.value.contains("- `C`"), "{}", content.value);
                    assert!(!content.value.contains("`C`: `C`"), "{}", content.value);
                }
                _ => panic!("expected markdown documentation"),
            }
        }
    }

    #[test]
    fn destructured_range_parameter_is_shown_with_its_bounds() {
        let text = "Template MatchFail(x~y > range):\n    span x~y\n    low x\n\nC: MatchFail(1~2";
        let cst = parse(text);
        let help = get_signature_help(&cst, text, end_position(text), &load_locale("en"))
            .expect("signature help");

        assert_eq!(help.signatures.len(), 1);
        let signature = &help.signatures[0];
        assert!(
            signature.label.contains("x~y > range"),
            "signature label must contain the destructured parameter, got {}",
            signature.label
        );

        let params = signature.parameters.as_ref().expect("parameters");
        assert_eq!(params.len(), 1);
        match &params[0].label {
            ParameterLabel::LabelOffsets([start, end]) => {
                let utf16 = signature.label.encode_utf16().collect::<Vec<_>>();
                let slice = String::from_utf16(&utf16[*start as usize..*end as usize]).unwrap();
                assert_eq!(slice, "x~y > range");
            }
            _ => panic!("expected label offsets for bold highlighting"),
        }
    }
}
