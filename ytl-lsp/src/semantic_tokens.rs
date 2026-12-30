use tower_lsp_server::ls_types::{
    SemanticToken, SemanticTokenModifier, SemanticTokenType, SemanticTokensLegend,
};
use ytl_core::append;
use ytl_core::directives;
use ytl_core::lexer::{TokenKind, tokenize};
use ytl_core::syntax::{SyntaxNode, YtlKind};

pub const LEGEND_TYPES: &[SemanticTokenType] = &[
    SemanticTokenType::KEYWORD, // 0: Template, Include, Const, Realm, #allow
    SemanticTokenType::CLASS,   // 1: reference namespace part (*Block.field)
    SemanticTokenType::PROPERTY, // 2: FieldName / reference field
    SemanticTokenType::STRING,  // 3: strings, paths, urls, include targets
    SemanticTokenType::NUMBER,  // 4: numbers, ports, numeric range bounds
    SemanticTokenType::TYPE,    // 5: BlockName
    SemanticTokenType::VARIABLE, // 6: reserved for compatibility
    SemanticTokenType::REGEXP,  // 7: regex (y'...')
    SemanticTokenType::OPERATOR, // 8: operators and punctuation
    SemanticTokenType::COMMENT, // 9: comments
    SemanticTokenType::PARAMETER, // 10: template parameters and body substitutions
    SemanticTokenType::ENUM_MEMBER, // 11: inheritance parent block names
    SemanticTokenType::new("typeAnnotation"), // 12: builtin types after `>` and directive targets
    SemanticTokenType::new("ipv4"), // 13: IPv4 address
    SemanticTokenType::new("cidr"), // 14: CIDR subnet
    SemanticTokenType::new("ipv6"), // 15: IPv6 address
    SemanticTokenType::new("mac"), // 16: MAC address
    SemanticTokenType::new("uuid"), // 17: UUID
    SemanticTokenType::new("env"), // 18: environment variable ($DB_HOST)
    SemanticTokenType::new("constField"), // 19: field declared with Const
    SemanticTokenType::FUNCTION, // 20: template name and template call name
    SemanticTokenType::new("endpointPort"), // 21: port part in ipv4.port / ipv6.port / cidr.port
    SemanticTokenType::new("booleanConstant"), // 22: @true / @false
    SemanticTokenType::new("nullConstant"), // 23: @null / @nil / @none
    SemanticTokenType::new("specialNumber"), // 24: @NaN / @Inf
];

pub const LEGEND_MODIFIERS: &[SemanticTokenModifier] = &[
    SemanticTokenModifier::DECLARATION,     // bit 0 (1)
    SemanticTokenModifier::DEFAULT_LIBRARY, // bit 1 (2)
    SemanticTokenModifier::READONLY,        // bit 2 (4)
];

const KEYWORD: u32 = 0;
const CLASS: u32 = 1;
const PROPERTY: u32 = 2;
const STRING: u32 = 3;
const NUMBER: u32 = 4;
const TYPE: u32 = 5;
const REGEXP: u32 = 7;
const OPERATOR: u32 = 8;
const COMMENT: u32 = 9;
const PARAMETER: u32 = 10;
const ENUM_MEMBER: u32 = 11;
const TYPE_ANNOTATION: u32 = 12;
const IPV4: u32 = 13;
const CIDR: u32 = 14;
const IPV6: u32 = 15;
const MAC: u32 = 16;
const UUID: u32 = 17;
const ENV: u32 = 18;
const CONST_FIELD: u32 = 19;
const FUNCTION: u32 = 20;
const ENDPOINT_PORT: u32 = 21;
const BOOLEAN_CONSTANT: u32 = 22;
const NULL_CONSTANT: u32 = 23;
const SPECIAL_NUMBER: u32 = 24;

const DECLARATION: u32 = 1;
const DEFAULT_LIBRARY: u32 = 2;
const READONLY: u32 = 4;

pub fn get_legend() -> SemanticTokensLegend {
    SemanticTokensLegend {
        token_types: LEGEND_TYPES.to_vec(),
        token_modifiers: LEGEND_MODIFIERS.to_vec(),
    }
}

fn emit_typed_endpoint_fields(
    text: &str,
    root: &SyntaxNode,
    out: &mut Vec<(u32, u32, u32, u32, u32)>,
) -> Vec<(usize, usize)> {
    let mut covered = Vec::new();

    for node in root.descendants() {
        if node.kind() != YtlKind::Field {
            continue;
        }
        let field_start = usize::from(node.text_range().start());
        let field_end = usize::from(node.text_range().end());
        let Some(slice) = text.get(field_start..field_end) else {
            continue;
        };
        let Some(arrow_rel) = slice.find('>') else {
            continue;
        };
        let after_arrow = &slice[arrow_rel + 1..];
        let ws_len = after_arrow.len() - after_arrow.trim_start().len();
        let type_and_val = &after_arrow[ws_len..];

        let type_end = type_and_val
            .find(|c: char| c.is_whitespace())
            .unwrap_or(type_and_val.len());
        let type_name = type_and_val[..type_end].to_ascii_lowercase();
        if !matches!(type_name.as_str(), "ipv4.port" | "ipv6.port" | "cidr.port") {
            continue;
        }

        let rest = &type_and_val[type_end..];
        let val_ws = rest.len() - rest.trim_start().len();
        let val_raw = rest[val_ws..].trim_end();
        let val_raw = val_raw
            .split('#')
            .next()
            .unwrap_or(val_raw)
            .split("//")
            .next()
            .unwrap_or(val_raw)
            .trim_end();
        if val_raw.is_empty() {
            continue;
        }

        let val_start = field_start + arrow_rel + 1 + ws_len + type_end + val_ws;
        let val_end = val_start + val_raw.len();
        push_multiline_token(text, val_start, val_raw, ENDPOINT_PORT, 0, out);
        covered.push((val_start, val_end));
    }

    covered
}

pub fn build_semantic_tokens(text: &str, root: &SyntaxNode) -> Vec<SemanticToken> {
    let mut raw: Vec<(u32, u32, u32, u32, u32)> = Vec::new();
    let covered_endpoints = emit_typed_endpoint_fields(text, root, &mut raw);

    for element in root.descendants_with_tokens() {
        let Some(token) = element.into_token() else {
            continue;
        };

        let kind = token.kind();
        let token_text = token.text();
        let start_byte = usize::from(token.text_range().start());

        if covered_endpoints
            .iter()
            .any(|&(s, e)| start_byte >= s && start_byte < e)
        {
            continue;
        }

        // Punctuation is sometimes stored as trivia by the parser, so classify
        // it by text before skipping whitespace.
        if is_punctuation(token_text) {
            push_multiline_token(text, start_byte, token_text, OPERATOR, 0, &mut raw);
            continue;
        }

        let trimmed = token_text.trim_start();
        if directives::parse_directive_line(trimmed).is_some() {
            emit_directive(text, start_byte, token_text, &mut raw);
            continue;
        }

        if matches!(kind, YtlKind::Whitespace | YtlKind::Error) {
            if is_comment_start(trimmed) {
                let leading = token_text.len() - trimmed.len();
                push_multiline_token(text, start_byte + leading, trimmed, COMMENT, 0, &mut raw);
            }
            continue;
        }

        if kind == YtlKind::Comment {
            push_multiline_token(text, start_byte, token_text, COMMENT, 0, &mut raw);
            continue;
        }

        if kind == YtlKind::Comma {
            push_multiline_token(text, start_byte, token_text, OPERATOR, 0, &mut raw);
            continue;
        }

        // Inheritance parents `{Parent1, Parent2}`.
        if token
            .parent_ancestors()
            .any(|node| node.kind() == YtlKind::BlockParents)
        {
            push_multiline_token(text, start_byte, token_text, ENUM_MEMBER, 0, &mut raw);
            continue;
        }

        let parent_kind = token.parent().map(|parent| parent.kind());

        if matches!(
            kind,
            YtlKind::TemplateKeyword
                | YtlKind::ConstKeyword
                | YtlKind::Realm
                | YtlKind::Include
        ) {
            push_multiline_token(text, start_byte, token_text, KEYWORD, 0, &mut raw);
            continue;
        }

        if is_keyword_token(kind, token_text) {
            push_multiline_token(text, start_byte, token_text, KEYWORD, 0, &mut raw);
            continue;
        }

        match kind {
            YtlKind::TemplateName => {
                push_multiline_token(
                    text,
                    start_byte,
                    token_text,
                    FUNCTION,
                    DECLARATION,
                    &mut raw,
                );
            }
            YtlKind::TemplateCallName => {
                push_multiline_token(text, start_byte, token_text, FUNCTION, 0, &mut raw);
            }
            YtlKind::TemplateParamTypeMarker => {
                push_multiline_token(text, start_byte, token_text, OPERATOR, 0, &mut raw);
            }
            YtlKind::TemplateParamType => {
                push_multiline_token(
                    text,
                    start_byte,
                    token_text,
                    TYPE_ANNOTATION,
                    DEFAULT_LIBRARY,
                    &mut raw,
                );
            }
            YtlKind::TemplateParam => {
                emit_template_param(text, start_byte, token_text, &mut raw);
            }
            YtlKind::TemplateArg => {
                emit_value_tokens(text, start_byte, token_text, None, &mut raw);
            }
            YtlKind::Reference => {
                push_reference_tokens(text, start_byte, token_text, &mut raw);
            }
            YtlKind::BlockName => {
                if token_text.starts_with('"') {
                    push_multiline_token(text, start_byte, token_text, PARAMETER, 0, &mut raw);
                } else {
                    push_multiline_token(text, start_byte, token_text, TYPE, DECLARATION, &mut raw);
                }
            }
            YtlKind::FieldName => {
                let is_const = parent_kind == Some(YtlKind::ConstKeyword);
                let (token_type, modifier) = if is_const {
                    (CONST_FIELD, DECLARATION | READONLY)
                } else {
                    (PROPERTY, 0)
                };
                push_multiline_token(text, start_byte, token_text, token_type, modifier, &mut raw);
            }
            YtlKind::FieldValue => {
                let field_node = token.parent().filter(|node| node.kind() == YtlKind::Field);
                let field_name = field_node
                    .as_ref()
                    .and_then(|node| {
                        node.children_with_tokens()
                            .filter_map(|element| element.into_token())
                            .find(|child| child.kind() == YtlKind::FieldName)
                    })
                    .map(|child| child.text().trim().to_string())
                    .unwrap_or_default();
                if field_name == "Include" {
                    push_multiline_token(text, start_byte, token_text, STRING, 0, &mut raw);
                } else {
                    let inherited_type = field_node.as_ref().and_then(inherited_append_type);
                    if inherited_type.as_deref().is_some_and(|type_name| {
                        matches!(type_name, "ipv4.port" | "ipv6.port" | "cidr.port")
                    }) {
                        push_multiline_token(
                            text,
                            start_byte,
                            token_text,
                            ENDPOINT_PORT,
                            0,
                            &mut raw,
                        );
                    } else {
                        emit_value_tokens(
                            text,
                            start_byte,
                            token_text,
                            inherited_type.as_deref(),
                            &mut raw,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    sort_and_deduplicate(&mut raw);
    encode_deltas(raw)
}

fn is_punctuation(text: &str) -> bool {
    matches!(text, ":" | "," | "(" | ")" | "{" | "}" | "[" | "]")
}

fn inherited_append_type(field: &SyntaxNode) -> Option<String> {
    let base_name = append::append_base_name(field)?;
    let declaration = append::find_scope_declaration(field, &base_name)?;
    append::field_explicit_type(&declaration).map(|type_name| type_name.to_ascii_lowercase())
}

fn is_comment_start(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || ytl_core::lexer::is_hash_comment_start(trimmed)
}

fn is_keyword_token(kind: YtlKind, text: &str) -> bool {
    if !matches!(kind, YtlKind::FieldName | YtlKind::BlockName) {
        return false;
    }
    matches!(text, "Const" | "Realm" | "Include")
}

fn emit_directive(
    text: &str,
    start_byte: usize,
    raw: &str,
    out: &mut Vec<(u32, u32, u32, u32, u32)>,
) {
    let trimmed = raw.trim_start();
    let base = start_byte + (raw.len() - trimmed.len());

    let (open_idx, open_char, close_char) = if let Some(idx) = trimmed.find('<') {
        (idx, "<", ">")
    } else if let Some(idx) = trimmed.find('(') {
        (idx, "(", ")")
    } else {
        push_multiline_token(text, base, trimmed, COMMENT, 0, out);
        return;
    };

    let Some(close_offset) = trimmed[open_idx..].find(close_char) else {
        push_multiline_token(text, base, trimmed, COMMENT, 0, out);
        return;
    };
    let close_idx = open_idx + close_offset;

    push_multiline_token(text, base, "#allow", KEYWORD, 0, out);
    push_multiline_token(text, base + open_idx, open_char, OPERATOR, 0, out);

    let inside = &trimmed[open_idx + 1..close_idx];
    let inside_leading = inside.len() - inside.trim_start().len();
    let inside_trimmed = inside.trim();
    if !inside_trimmed.is_empty() {
        push_multiline_token(
            text,
            base + open_idx + 1 + inside_leading,
            inside_trimmed,
            TYPE_ANNOTATION,
            DEFAULT_LIBRARY,
            out,
        );
    }

    push_multiline_token(text, base + close_idx, close_char, OPERATOR, 0, out);

    let trailing = &trimmed[close_idx + close_char.len()..];
    let trailing_trimmed = trailing.trim_start();
    if is_comment_start(trailing_trimmed) {
        let trailing_leading = trailing.len() - trailing_trimmed.len();
        push_multiline_token(
            text,
            base + close_idx + close_char.len() + trailing_leading,
            trailing_trimmed,
            COMMENT,
            0,
            out,
        );
    }
}

fn emit_template_param(
    text: &str,
    start_byte: usize,
    raw: &str,
    out: &mut Vec<(u32, u32, u32, u32, u32)>,
) {
    if let Some(tilde_idx) = raw.find('~') {
        let left = &raw[..tilde_idx];
        let right = &raw[tilde_idx + 1..];

        if !left.is_empty() {
            push_multiline_token(text, start_byte, left, PARAMETER, DECLARATION, out);
        }
        push_multiline_token(text, start_byte + tilde_idx, "~", OPERATOR, 0, out);
        if !right.is_empty() {
            push_multiline_token(
                text,
                start_byte + tilde_idx + 1,
                right,
                PARAMETER,
                DECLARATION,
                out,
            );
        }
    } else {
        push_multiline_token(text, start_byte, raw, PARAMETER, DECLARATION, out);
    }
}

fn try_merge_hex_address(
    sub_tokens: &[ytl_core::lexer::Token],
    start_index: usize,
) -> Option<(usize, usize, u32)> {
    let mut combined = String::new();
    let mut byte_len = 0usize;

    for (i, tok) in sub_tokens[start_index..].iter().enumerate() {
        if matches!(
            tok.kind,
            TokenKind::Whitespace | TokenKind::Newline | TokenKind::Comma
        ) || matches!(
            tok.text.as_str(),
            "[" | "]" | "(" | ")" | "{" | "}" | ">" | "=" | "\""
        ) {
            break;
        }
        combined.push_str(&tok.text);
        byte_len += tok.text.len();
        let end_index = start_index + i + 1;

        if looks_like_uuid(&combined) {
            return Some((end_index, byte_len, UUID));
        }
        if looks_like_mac(&combined) {
            return Some((end_index, byte_len, MAC));
        }
    }

    None
}

fn try_merge_endpoint_with_port(
    sub_tokens: &[ytl_core::lexer::Token],
    start_index: usize,
    hint: Option<&str>,
) -> Option<(usize, usize)> {
    if !matches!(hint, Some("ipv4.port" | "ipv6.port" | "cidr.port")) {
        return None;
    }

    let mut combined = String::new();
    let mut byte_len = 0usize;
    let mut end_index = start_index;

    for (i, tok) in sub_tokens[start_index..].iter().enumerate() {
        if matches!(
            tok.kind,
            TokenKind::Whitespace | TokenKind::Newline | TokenKind::Comma
        ) {
            break;
        }
        combined.push_str(&tok.text);
        byte_len += tok.text.len();
        end_index = start_index + i + 1;
    }

    let valid = match hint {
        Some("ipv6.port") => combined.rsplit_once("]:").is_some_and(|(a, p)| {
            !a.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())
        }),
        Some("ipv4.port" | "cidr.port") => combined.rsplit_once(':').is_some_and(|(a, p)| {
            !a.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())
        }),
        _ => false,
    };

    valid.then_some((end_index, byte_len))
}

fn emit_value_tokens(
    full_text: &str,
    start_byte: usize,
    raw: &str,
    inherited_type: Option<&str>,
    out: &mut Vec<(u32, u32, u32, u32, u32)>,
) {
    let sub_tokens = tokenize(raw);
    let mut offset = start_byte;
    let mut declared_type: Option<String> = inherited_type.map(str::to_string);
    let mut expect_type = false;
    let mut index = 0;

    while index < sub_tokens.len() {
        let sub = &sub_tokens[index];
        let sub_start = offset;
        offset += sub.text.len();

        if matches!(
            sub.kind,
            TokenKind::Whitespace | TokenKind::Newline | TokenKind::Comma
        ) {
            index += 1;
            continue;
        }

        if sub.kind == TokenKind::Operator && sub.text == ">" {
            push_multiline_token(full_text, sub_start, &sub.text, OPERATOR, 0, out);
            expect_type = true;
            index += 1;
            continue;
        }

        if expect_type && sub.kind == TokenKind::Word {
            let type_key = sub.text.to_ascii_lowercase();
            push_multiline_token(
                full_text,
                sub_start,
                &sub.text,
                TYPE_ANNOTATION,
                DEFAULT_LIBRARY,
                out,
            );
            declared_type = Some(type_key);
            expect_type = false;
            index += 1;
            continue;
        }

        if !expect_type {
            if let Some((next_idx, span_len)) =
                try_merge_endpoint_with_port(&sub_tokens, index, declared_type.as_deref())
            {
                let full_slice = &raw[sub_start - start_byte..sub_start - start_byte + span_len];
                push_multiline_token(full_text, sub_start, full_slice, ENDPOINT_PORT, 0, out);
                offset = sub_start + span_len;
                index = next_idx;
                continue;
            }
            if let Some((next_idx, span_len, addr_type)) = try_merge_hex_address(&sub_tokens, index)
            {
                let full_slice = &raw[sub_start - start_byte..sub_start - start_byte + span_len];
                push_multiline_token(full_text, sub_start, full_slice, addr_type, 0, out);
                offset = sub_start + span_len;
                index = next_idx;
                continue;
            }
        }

        if sub.kind == TokenKind::Reference {
            push_reference_tokens(full_text, sub_start, &sub.text, out);
            index += 1;
            continue;
        }

        if sub.kind == TokenKind::Range {
            emit_range(full_text, sub_start, &sub.text, out);
            index += 1;
            continue;
        }

        if sub.kind == TokenKind::Word && sub.text.ends_with('%') && sub.text.len() > 1 {
            let number_part = &sub.text[..sub.text.len() - 1];
            if number_part
                .chars()
                .all(|ch| ch.is_ascii_digit() || ch == '.' || ch == '+' || ch == '-')
            {
                push_multiline_token(full_text, sub_start, number_part, NUMBER, 0, out);
                let percent_start = sub_start + number_part.len();
                push_multiline_token(full_text, percent_start, "%", OPERATOR, 0, out);
                index += 1;
                continue;
            }
        }

        if emit_addr_with_port(
            full_text,
            sub_start,
            &sub.text,
            declared_type.as_deref(),
            out,
        ) {
            index += 1;
            continue;
        }

        let token_type = classify_value_token(&sub.kind, &sub.text, declared_type.as_deref());
        push_multiline_token(full_text, sub_start, &sub.text, token_type, 0, out);
        index += 1;
    }
}

fn emit_range(
    full_text: &str,
    start_byte: usize,
    raw: &str,
    out: &mut Vec<(u32, u32, u32, u32, u32)>,
) {
    let Some(tilde_idx) = raw.find('~') else {
        push_multiline_token(full_text, start_byte, raw, NUMBER, 0, out);
        return;
    };

    let left = &raw[..tilde_idx];
    let right = &raw[tilde_idx + 1..];

    if !left.is_empty() {
        push_multiline_token(full_text, start_byte, left, range_side_type(left), 0, out);
    }
    push_multiline_token(full_text, start_byte + tilde_idx, "~", OPERATOR, 0, out);
    if !right.is_empty() {
        push_multiline_token(
            full_text,
            start_byte + tilde_idx + 1,
            right,
            range_side_type(right),
            0,
            out,
        );
    }
}

fn emit_addr_with_port(
    full_text: &str,
    start_byte: usize,
    raw: &str,
    hint: Option<&str>,
    out: &mut Vec<(u32, u32, u32, u32, u32)>,
) -> bool {
    let valid = match hint {
        Some("ipv4.port") => raw.rsplit_once(':').is_some_and(|(a, p)| {
            !a.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())
        }),
        Some("ipv6.port") => raw.rsplit_once("]:").is_some_and(|(a, p)| {
            !a.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())
        }),
        Some("cidr.port") => raw.rsplit_once(':').is_some_and(|(a, p)| {
            !a.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())
        }),
        _ => false,
    };

    if !valid {
        return false;
    }

    push_multiline_token(full_text, start_byte, raw, ENDPOINT_PORT, 0, out);
    true
}

fn range_side_type(value: &str) -> u32 {
    if value.trim().parse::<f64>().is_ok() {
        NUMBER
    } else {
        PARAMETER
    }
}

fn classify_value_token(kind: &TokenKind, text: &str, hint: Option<&str>) -> u32 {
    if *kind == TokenKind::Comment {
        return COMMENT;
    }

    if matches!(
        kind,
        TokenKind::Operator
            | TokenKind::Colon
            | TokenKind::Comma
            | TokenKind::OpenBrace
            | TokenKind::CloseBrace
            | TokenKind::OpenBracket
            | TokenKind::CloseBracket
            | TokenKind::OpenParen
            | TokenKind::CloseParen
    ) {
        return OPERATOR;
    }

    if let Some(hint) = hint {
        if let Some(token_type) = hinted_type(hint) {
            return token_type;
        }
    }

    match kind {
        TokenKind::StringLiteral | TokenKind::Path | TokenKind::Url | TokenKind::HexColor => STRING,
        TokenKind::Regex => REGEXP,
        TokenKind::Comment => COMMENT,
        TokenKind::EnvVar => ENV,
        TokenKind::IpV6 => IPV6,
        TokenKind::Network => classify_network(text),
        TokenKind::Range => NUMBER,
        TokenKind::Word => classify_word(text),
        TokenKind::Operator
        | TokenKind::Colon
        | TokenKind::Comma
        | TokenKind::OpenBrace
        | TokenKind::CloseBrace
        | TokenKind::OpenBracket
        | TokenKind::CloseBracket
        | TokenKind::OpenParen
        | TokenKind::CloseParen => OPERATOR,
        _ => STRING,
    }
}

fn hinted_type(hint: &str) -> Option<u32> {
    Some(match hint {
        "ipv4" | "ipv4.port" => IPV4,
        "cidr" | "cidr.port" => CIDR,
        "ipv6" | "ipv6.port" => IPV6,
        "mac" => MAC,
        "uuid" => UUID,
        "port" => NUMBER,
        "regex" => REGEXP,
        "url" | "email" | "path" | "string" => STRING,
        "int" | "float" | "range" | "percentage" => NUMBER,
        "bool" => BOOLEAN_CONSTANT,
        _ => return None,
    })
}

fn classify_network(text: &str) -> u32 {
    if looks_like_cidr(text) {
        return CIDR;
    }
    if text.parse::<std::net::Ipv4Addr>().is_ok() {
        return IPV4;
    }
    if looks_like_ipv6(text) {
        return IPV6;
    }
    if looks_like_mac(text) {
        return MAC;
    }
    STRING
}

fn looks_like_ipv6(text: &str) -> bool {
    let address = text.split_once('/').map_or(text, |(address, _)| address);
    let address = address
        .split_once('%')
        .map_or(address, |(address, _)| address);
    address.parse::<std::net::Ipv6Addr>().is_ok()
}

fn classify_word(text: &str) -> u32 {
    let lower = text.to_ascii_lowercase();
    if matches!(lower.as_str(), "@true" | "@false") {
        return BOOLEAN_CONSTANT;
    }
    if matches!(lower.as_str(), "@null" | "@nil" | "@none") {
        return NULL_CONSTANT;
    }
    if matches!(lower.as_str(), "@nan" | "@inf") {
        return SPECIAL_NUMBER;
    }
    if looks_like_uuid(text) {
        return UUID;
    }
    if looks_like_mac(text) {
        return MAC;
    }
    if text.contains('@') && text.contains('.') {
        return STRING;
    }
    if text.parse::<std::net::Ipv4Addr>().is_ok() {
        return IPV4;
    }
    if looks_like_cidr(text) {
        return CIDR;
    }
    if looks_numeric(text) {
        return NUMBER;
    }
    PARAMETER
}

fn looks_numeric(text: &str) -> bool {
    let trimmed = text.trim();
    let body = trimmed.trim_start_matches(['+', '-']);
    body.chars().next().is_some_and(|ch| ch.is_ascii_digit())
}

fn looks_like_uuid(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let expected = [8, 4, 4, 4, 12];
    parts
        .iter()
        .zip(expected.iter())
        .all(|(part, len)| part.len() == *len && part.chars().all(|ch| ch.is_ascii_hexdigit()))
}

fn looks_like_mac(text: &str) -> bool {
    let clean: String = text
        .chars()
        .filter(|ch| !matches!(ch, ':' | '-' | '.'))
        .collect();
    if clean.is_empty() || !clean.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return false;
    }
    matches!(clean.len(), 12 | 16 | 20 | 40)
}

fn looks_like_cidr(text: &str) -> bool {
    let Some((address, prefix)) = text.split_once('/') else {
        return false;
    };
    if prefix.is_empty() || !prefix.chars().all(|ch| ch.is_ascii_digit()) {
        return false;
    }
    if address.parse::<std::net::Ipv4Addr>().is_ok() {
        return prefix.parse::<u8>().is_ok_and(|value| value <= 32);
    }
    if address.parse::<std::net::Ipv6Addr>().is_ok() {
        return prefix.parse::<u8>().is_ok_and(|value| value <= 128);
    }
    false
}

fn push_reference_tokens(
    full_text: &str,
    start_byte: usize,
    raw: &str,
    out: &mut Vec<(u32, u32, u32, u32, u32)>,
) {
    let Some(body) = raw.strip_prefix('*') else {
        push_multiline_token(full_text, start_byte, raw, CLASS, 0, out);
        return;
    };

    push_multiline_token(full_text, start_byte, "*", OPERATOR, 0, out);

    let segments: Vec<&str> = body.split('.').collect();
    let mut cursor = start_byte + 1;

    for (index, segment) in segments.iter().enumerate() {
        if index > 0 {
            push_multiline_token(full_text, cursor, ".", OPERATOR, 0, out);
            cursor += 1;
        }

        let token_type = if index + 1 == segments.len() {
            PROPERTY
        } else {
            CLASS
        };
        push_multiline_token(full_text, cursor, segment, token_type, 0, out);
        cursor += segment.len();
    }
}

fn sort_and_deduplicate(raw: &mut Vec<(u32, u32, u32, u32, u32)>) {
    raw.sort_by_key(|(line, col, _, _, _)| (*line, *col));

    let mut last_line = 0u32;
    let mut last_end = 0u32;
    let mut has_last = false;

    raw.retain(|(line, col, length, _, _)| {
        let keep = !has_last || *line != last_line || *col >= last_end;
        if keep {
            last_line = *line;
            last_end = col.saturating_add(*length);
            has_last = true;
        }
        keep
    });
}

fn encode_deltas(raw: Vec<(u32, u32, u32, u32, u32)>) -> Vec<SemanticToken> {
    let mut result = Vec::with_capacity(raw.len());
    let mut prev_line = 0u32;
    let mut prev_col = 0u32;

    for (line, col, length, token_type, token_modifiers_bitset) in raw {
        let delta_line = line.saturating_sub(prev_line);
        let delta_start = if delta_line == 0 {
            col.saturating_sub(prev_col)
        } else {
            col
        };

        result.push(SemanticToken {
            delta_line,
            delta_start,
            length,
            token_type,
            token_modifiers_bitset,
        });

        prev_line = line;
        prev_col = col;
    }

    result
}

fn push_multiline_token(
    full_text: &str,
    start_byte: usize,
    slice: &str,
    token_type: u32,
    modifiers: u32,
    out: &mut Vec<(u32, u32, u32, u32, u32)>,
) {
    let mut local_byte = start_byte;
    for line_part in slice.split('\n') {
        let clean_part = line_part.strip_suffix('\r').unwrap_or(line_part);
        let utf16_len = clean_part.encode_utf16().count() as u32;

        if utf16_len > 0 {
            let (line, col_utf16) = byte_offset_to_utf16_pos(full_text, local_byte);
            out.push((line, col_utf16, utf16_len, token_type, modifiers));
        }
        local_byte += line_part.len() + 1;
    }
}

fn byte_offset_to_utf16_pos(text: &str, byte_offset: usize) -> (u32, u32) {
    let mut clamped = byte_offset.min(text.len());
    while clamped > 0 && !text.is_char_boundary(clamped) {
        clamped -= 1;
    }
    let prefix = &text[..clamped];
    let line = prefix.bytes().filter(|&byte| byte == b'\n').count() as u32;
    let line_start = prefix.rfind('\n').map_or(0, |idx| idx + 1);
    let col_utf16 = text[line_start..clamped].encode_utf16().count() as u32;
    (line, col_utf16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ytl_core::cst_parser::parse_to_cst;
    use ytl_core::lexer::tokenize;

    fn decode(tokens: &[SemanticToken]) -> Vec<(u32, u32, u32, u32)> {
        let mut line = 0u32;
        let mut col = 0u32;
        let mut decoded = Vec::new();

        for token in tokens {
            line += token.delta_line;
            col = if token.delta_line == 0 {
                col + token.delta_start
            } else {
                token.delta_start
            };
            decoded.push((line, col, token.length, token.token_type));
        }

        decoded
    }

    fn semantic_tokens(text: &str) -> Vec<(u32, u32, u32, u32)> {
        let root = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        decode(&build_semantic_tokens(text, &root))
    }

    fn semantic_tokens_with_modifiers(text: &str) -> Vec<(u32, u32, u32, u32, u32)> {
        let root = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
        let mut line = 0u32;
        let mut col = 0u32;
        let mut decoded = Vec::new();
        for token in build_semantic_tokens(text, &root) {
            line += token.delta_line;
            col = if token.delta_line == 0 {
                col + token.delta_start
            } else {
                token.delta_start
            };
            decoded.push((
                line,
                col,
                token.length,
                token.token_type,
                token.token_modifiers_bitset,
            ));
        }
        decoded
    }

    fn types_on(tokens: &[(u32, u32, u32, u32)], line: u32) -> Vec<u32> {
        tokens
            .iter()
            .filter(|(token_line, _, _, _)| *token_line == line)
            .map(|(_, _, _, token_type)| *token_type)
            .collect()
    }

    fn assert_sorted_and_non_overlapping(tokens: &[(u32, u32, u32, u32)]) {
        let mut previous: Option<(u32, u32)> = None;
        for &(line, col, length, _) in tokens {
            if let Some((prev_line, prev_end)) = previous {
                assert!(
                    line > prev_line || col >= prev_end,
                    "tokens must be sorted and must not overlap: \
                     previous line {prev_line} end {prev_end}, current {line}:{col}"
                );
            }
            previous = Some((line, col + length));
        }
    }

    #[test]
    fn multiline_template_call_emits_call_and_argument_tokens() {
        let text = "Template CreateSword(\n    sword_name > string,\n    min_dmg > int,\n    max_dmg > int,\n    rarity > string,\n):\n    name sword_name\n    damage min_dmg~max_dmg\n    rarity rarity\n\nCxs: CreateSword(\n    \"Iron Sword\",\n    5,\n    10,\n    \"common\",\n)\n";
        let tokens = semantic_tokens(text);

        assert!(
            tokens
                .iter()
                .any(|(line, _, _, token_type)| *line == 10 && *token_type == FUNCTION),
            "template call name must be highlighted on its own line: {tokens:?}"
        );
        for line in 11..=14 {
            assert!(
                tokens
                    .iter()
                    .any(|(token_line, _, _, token_type)| *token_line == line
                        && matches!(*token_type, STRING | NUMBER | PARAMETER)),
                "argument on line {line} must be highlighted: {tokens:?}"
            );
        }
        assert_sorted_and_non_overlapping(&tokens);
    }

    #[test]
    fn covers_template_directives_keywords_and_literals() {
        let text = "#allow<security.cidr>\n\
Template CreateSword(x~y > range, ip > ipv4):\n\
    name x~y\n\
    address ip\n\
    enabled @true\n\
    disabled @false\n\
\n\
Include \"base.ytl\"\n\
\n\
C: CreateSword(1~2, 1.1.1.1)\n";
        let tokens = semantic_tokens(text);
        assert_sorted_and_non_overlapping(&tokens);

        let header = types_on(&tokens, 1);
        assert!(header.contains(&KEYWORD), "Template keyword: {header:?}");
        assert!(header.contains(&FUNCTION), "template name: {header:?}");
        assert_eq!(
            header
                .iter()
                .filter(|token_type| **token_type == PARAMETER)
                .count(),
            3,
            "x, y and ip parameters: {header:?}"
        );
        assert_eq!(
            header
                .iter()
                .filter(|token_type| **token_type == TYPE_ANNOTATION)
                .count(),
            2,
            "range and ipv4 types: {header:?}"
        );
        assert!(header.contains(&OPERATOR), "> and punctuation: {header:?}");

        let directive = types_on(&tokens, 0);
        assert!(
            directive.contains(&KEYWORD),
            "#allow keyword: {directive:?}"
        );
        assert!(
            directive.contains(&TYPE_ANNOTATION),
            "security.cidr target: {directive:?}"
        );
        assert!(
            directive.contains(&OPERATOR),
            "directive brackets: {directive:?}"
        );

        let body = types_on(&tokens, 2);
        assert!(body.contains(&PROPERTY), "field name: {body:?}");
        assert_eq!(
            body.iter()
                .filter(|token_type| **token_type == PARAMETER)
                .count(),
            2,
            "x~y body substitution must stay a parameter: {body:?}"
        );
        assert!(body.contains(&OPERATOR), "~ operator: {body:?}");
        assert!(
            types_on(&tokens, 3).contains(&PARAMETER),
            "single parameter substitution: {:?}",
            types_on(&tokens, 3)
        );
        assert!(
            types_on(&tokens, 4).contains(&BOOLEAN_CONSTANT),
            "@true: {:?}",
            types_on(&tokens, 4)
        );
        assert!(
            types_on(&tokens, 5).contains(&BOOLEAN_CONSTANT),
            "@false: {:?}",
            types_on(&tokens, 5)
        );

        let include = types_on(&tokens, 7);
        assert!(include.contains(&KEYWORD), "Include keyword: {include:?}");
        assert!(include.contains(&STRING), "Include target: {include:?}");

        let call = types_on(&tokens, 9);
        assert!(call.contains(&FUNCTION), "call name: {call:?}");
        assert_eq!(
            call.iter()
                .filter(|token_type| **token_type == NUMBER)
                .count(),
            2,
            "1~2 bounds are numbers: {call:?}"
        );
        assert!(
            call.contains(&OPERATOR),
            "range/variable separators: {call:?}"
        );
        assert!(call.contains(&IPV4), "IPv4 argument: {call:?}");
    }

    #[test]
    fn at_prefixed_constants_have_constant_semantic_tokens() {
        let text = concat!(
            "C:\n",
            "    b1 @true\n",
            "    b2 @false\n",
            "    n1 @null\n",
            "    n2 @nil\n",
            "    n3 @none\n",
            "    s1 @NaN\n",
            "    s2 @Inf\n",
        );
        let tokens = semantic_tokens(text);
        assert_sorted_and_non_overlapping(&tokens);

        for (line, literal, expected) in [
            (1, "@true", BOOLEAN_CONSTANT),
            (2, "@false", BOOLEAN_CONSTANT),
            (3, "@null", NULL_CONSTANT),
            (4, "@nil", NULL_CONSTANT),
            (5, "@none", NULL_CONSTANT),
            (6, "@NaN", SPECIAL_NUMBER),
            (7, "@Inf", SPECIAL_NUMBER),
        ] {
            let line_text = text.lines().nth(line).unwrap();
            let col = line_text.find(literal).unwrap() as u32;
            assert!(
                tokens.contains(&(line as u32, col, literal.len() as u32, expected)),
                "{literal} must use semantic token type {expected}: {tokens:?}"
            );
        }

        for line in [6, 7] {
            let line_types = types_on(&tokens, line);
            assert!(
                !line_types.contains(&NUMBER),
                "special number on line {line} must not use plain number token: {tokens:?}"
            );
        }
    }

    #[test]
    fn unbracketed_ipv6_array_elements_use_ipv6_tokens() {
        let text = "IP6 > ipv6 [1::1, 1::1:a:d:c, fff::ffff:1.1.1.1]\n";
        let tokens = semantic_tokens(text);
        assert_sorted_and_non_overlapping(&tokens);

        for literal in ["1::1", "1::1:a:d:c", "fff::ffff:1.1.1.1"] {
            let col = text.find(literal).expect("literal must exist") as u32;
            assert!(
                tokens.contains(&(0, col, literal.len() as u32, IPV6)),
                "IPv6 literal {literal} must be one IPv6 semantic token: {tokens:?}"
            );
        }
        let line_types = types_on(&tokens, 0);
        assert!(
            !line_types.contains(&STRING),
            "IPv6 literals must not fall back to string: {tokens:?}"
        );
        assert!(
            !line_types.contains(&PARAMETER),
            "IPv6 parts must not fall back to parameter: {tokens:?}"
        );
        assert_eq!(
            line_types
                .iter()
                .filter(|token_type| **token_type == OPERATOR)
                .count(),
            5,
            "only >, array brackets, and commas should be operators: {tokens:?}"
        );
    }

    #[test]
    fn append_field_value_inherits_semantic_token_type_and_modifiers() {
        for value in ["[2001:db8::2]:443", "1.1.1.121122112122112"] {
            let text = format!("c > ipv6.port {value}\n+c {value}\n");
            let tokens = semantic_tokens_with_modifiers(&text);
            let base = tokens
                .iter()
                .find(|(line, col, _, _, _)| *line == 0 && *col == 14)
                .unwrap_or_else(|| panic!("missing base value token for {value}: {tokens:?}"));
            let appended = tokens
                .iter()
                .find(|(line, col, _, _, _)| *line == 1 && *col == 3)
                .unwrap_or_else(|| panic!("missing appended value token for {value}: {tokens:?}"));

            assert_eq!(
                appended.3, base.3,
                "append value semantic token type must match normal field for {value}: {tokens:?}"
            );
            assert_eq!(
                appended.4, base.4,
                "append value semantic token modifiers must match normal field for {value}: {tokens:?}"
            );
            assert_ne!(
                appended.3, STRING,
                "append value must not fall back to string for {value}: {tokens:?}"
            );
        }
    }

    #[test]
    fn hash_comments_require_space_or_eol() {
        let text = "c #BB1F1F\nc2 #FF00\nc3 123 # comment\n# standalone comment\n#allow<security.ipv4.metadata>\n";
        let tokens = semantic_tokens(text);
        assert_sorted_and_non_overlapping(&tokens);

        for line in [0, 1] {
            assert!(
                !types_on(&tokens, line).contains(&COMMENT),
                "hex color on line {line} must not be a comment: {tokens:?}"
            );
        }
        for line in [2, 3] {
            assert!(
                types_on(&tokens, line).contains(&COMMENT),
                "# with space must be a comment on line {line}: {tokens:?}"
            );
        }
        let directive = types_on(&tokens, 4);
        assert!(
            directive.contains(&KEYWORD),
            "#allow keyword: {directive:?}"
        );
        assert!(
            directive.contains(&TYPE_ANNOTATION),
            "allow target must be a directive: {directive:?}"
        );
    }

    #[test]
    fn cyrillic_and_emoji_use_utf16_offsets() {
        let text = "# Комментарий 😀\nТест:\n    поле \"😀\" 42\n";
        let tokens = semantic_tokens(text);
        assert_sorted_and_non_overlapping(&tokens);

        assert!(
            tokens.contains(&(0, 0, 16, COMMENT)),
            "comment length must count UTF-16 units: {tokens:?}"
        );
        assert!(
            tokens.contains(&(1, 0, 4, TYPE)),
            "cyrillic block name: {tokens:?}"
        );
        assert!(
            tokens.contains(&(2, 4, 4, PROPERTY)),
            "cyrillic field name: {tokens:?}"
        );
        assert!(
            tokens.contains(&(2, 9, 4, STRING)),
            "emoji string length must be UTF-16: {tokens:?}"
        );
        assert!(
            tokens.contains(&(2, 14, 2, NUMBER)),
            "number after emoji must use UTF-16 columns: {tokens:?}"
        );
    }

    #[test]
    fn inline_hash_comment_after_typed_value_is_comment_token() {
        let text = "class_e_start > ipv4 240.0.0.1            # LOW WARNING: Reserved Class E 240.0.0.0/4 (RFC 1112)\n";
        let hash_col = text.find('#').unwrap() as u32;
        let tokens = semantic_tokens(text);
        assert_sorted_and_non_overlapping(&tokens);
        assert!(
            tokens.iter().any(|(line, col, _, token_type)| *line == 0
                && *col == hash_col
                && *token_type == COMMENT),
            "inline comment must be highlighted as a comment: {tokens:?}"
        );
        assert!(
            !tokens.iter().any(|(line, col, _, token_type)| *line == 0
                && *col == hash_col
                && *token_type == IPV4),
            "inline comment must not be highlighted as part of ipv4 value: {tokens:?}"
        );
    }

    #[test]
    fn hash_comment_without_space_is_comment_token() {
        for text in [
            "#WARNING: Loopback 127.0.0.0/8\n",
            "x > ipv4 127.0.0.1#WARNING 127.0.0.0/8 [ ( \"\n",
        ] {
            let tokens = semantic_tokens(text);
            assert!(
                tokens
                    .iter()
                    .any(|(_, _, _, token_type)| *token_type == COMMENT),
                "hash text must be highlighted as a comment for {text:?}: {tokens:?}"
            );
        }
    }
}
