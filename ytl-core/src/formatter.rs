use std::fmt;

use crate::lexer::{Token, TokenKind, tokenize};

const DEFAULT_INDENT_WIDTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatOptions {
    pub indent_width: usize,
}

impl Default for FormatOptions {
    fn default() -> Self {
        Self {
            indent_width: DEFAULT_INDENT_WIDTH,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatError {
    pub line: usize,
    pub message: String,
}

impl FormatError {
    fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for FormatError {}

pub fn format_source(source: &str) -> Result<String, FormatError> {
    format_source_with_options(source, FormatOptions::default())
}

pub fn format_source_with_options(
    source: &str,
    options: FormatOptions,
) -> Result<String, FormatError> {
    let (bom, body) = match source.strip_prefix('\u{feff}') {
        Some(rest) => ("\u{feff}", rest),
        None => ("", source),
    };

    let tokens = tokenize(body);
    validate_tokens(&tokens)?;

    if tokens.is_empty() {
        return Ok(bom.to_string());
    }

    let eol = detect_eol(body);
    let groups = group_lines(&tokens);
    let indent_width = if options.indent_width == 0 {
        DEFAULT_INDENT_WIDTH
    } else {
        options.indent_width
    };

    let mut output = String::with_capacity(source.len() + groups.len() * indent_width);
    output.push_str(bom);

    let mut indent_stack = vec![0usize];
    let mut lines: Vec<FormattedLine> = groups
        .iter()
        .map(|tokens| format_line(tokens, &mut indent_stack, indent_width))
        .collect();
    align_template_call_runs(&mut lines);
    for line in lines {
        output.push_str(&line.text);
        output.push_str(eol);
    }

    Ok(output)
}

struct FormattedLine {
    text: String,
    depth: usize,
    call: Option<TemplateCallLine>,
}

struct TemplateCallLine {
    template_name: String,
    arg_count: usize,
    arg_widths: Vec<usize>,
    label: String,
    label_width: usize,
    open: String,
    args: Vec<String>,
    suffix: String,
    trailing_comma: bool,
}

fn validate_tokens(tokens: &[Token]) -> Result<(), FormatError> {
    let mut delimiters: Vec<(TokenKind, usize)> = Vec::new();

    for token in tokens {
        match token.kind {
            TokenKind::Unknown => {
                if is_unclosed_literal(&token.text) {
                    return Err(FormatError::new(
                        token.line + 1,
                        "cannot format unclosed literal",
                    ));
                }
            }
            TokenKind::Comment => {
                if token.text.starts_with("/*") && !token.text.ends_with("*/") {
                    return Err(FormatError::new(token.line + 1, "unclosed block comment"));
                }
            }
            TokenKind::OpenBrace | TokenKind::OpenBracket | TokenKind::OpenParen => {
                delimiters.push((token.kind.clone(), token.line + 1));
            }
            TokenKind::CloseBrace | TokenKind::CloseBracket | TokenKind::CloseParen => {
                let Some((open_kind, open_line)) = delimiters.pop() else {
                    return Err(FormatError::new(token.line + 1, "unexpected closing delimiter"));
                };
                if !delimiters_match(&open_kind, &token.kind) {
                    return Err(FormatError::new(
                        token.line + 1,
                        format!("unmatched closing delimiter (opened on line {open_line})"),
                    ));
                }
            }
            _ => {}
        }
    }

    if let Some((open_kind, open_line)) = delimiters.pop() {
        return Err(FormatError::new(
            open_line,
            format!("unclosed delimiter {}", delimiter_text(&open_kind)),
        ));
    }

    Ok(())
}

fn is_unclosed_literal(text: &str) -> bool {
    if text.starts_with("y'") {
        return text.len() < 3 || !text.ends_with('\'');
    }
    if let Some(quote) = text.chars().next().filter(|ch| matches!(ch, '"' | '\'')) {
        return text.len() < 2 || !text.ends_with(quote);
    }
    false
}

fn delimiters_match(open: &TokenKind, close: &TokenKind) -> bool {
    matches!(
        (open, close),
        (TokenKind::OpenBrace, TokenKind::CloseBrace)
            | (TokenKind::OpenBracket, TokenKind::CloseBracket)
            | (TokenKind::OpenParen, TokenKind::CloseParen)
    )
}

fn delimiter_text(kind: &TokenKind) -> &'static str {
    match kind {
        TokenKind::OpenBrace => "{",
        TokenKind::OpenBracket => "[",
        TokenKind::OpenParen => "(",
        _ => "delimiter",
    }
}

fn detect_eol(source: &str) -> &'static str {
    match source.find('\n') {
        Some(index) if index > 0 && source.as_bytes()[index - 1] == b'\r' => "\r\n",
        _ => "\n",
    }
}

fn group_lines(tokens: &[Token]) -> Vec<Vec<Token>> {
    let mut groups = Vec::new();
    let mut current = Vec::new();

    for token in tokens {
        if token.kind == TokenKind::Newline {
            groups.push(std::mem::take(&mut current));
        } else {
            current.push(token.clone());
        }
    }

    if !current.is_empty() {
        groups.push(current);
    }

    groups
}

fn format_line(
    tokens: &[Token],
    indent_stack: &mut Vec<usize>,
    indent_width: usize,
) -> FormattedLine {
    let mut leading = "";
    let mut start = 0usize;
    if let Some(first) = tokens.first()
        && first.kind == TokenKind::Whitespace
    {
        leading = first.text.as_str();
        start = 1;
    }

    let mut content: Vec<(&Token, bool)> = Vec::new();
    let mut pending_space = false;
    for token in &tokens[start..] {
        match token.kind {
            TokenKind::Whitespace => pending_space = true,
            TokenKind::Newline => {}
            _ => {
                content.push((token, pending_space));
                pending_space = false;
            }
        }
    }

    if content.is_empty() {
        return FormattedLine {
            text: String::new(),
            depth: 0,
            call: None,
        };
    }

    let original_indent = visual_width(leading);
    let comment_only = content
        .iter()
        .all(|(token, _)| token.kind == TokenKind::Comment);
    let depth = if comment_only {
        comment_depth(indent_stack, original_indent)
    } else {
        update_indent_stack(indent_stack, original_indent)
    };

    let new_indent_width = depth * indent_width;
    let delta = new_indent_width as isize - original_indent as isize;
    let has_top_level_colon = has_top_level_colon(&content);
    let is_template_decl = content.first().is_some_and(|(token, _)| {
        token.kind == TokenKind::Word && token.text == "Template"
    });
    let indent = " ".repeat(new_indent_width);
    let rendered = render_tokens_with_flags(
        &content,
        delta,
        has_top_level_colon,
        is_template_decl,
    );
    let text = format!("{indent}{rendered}");
    let call = if comment_only {
        None
    } else {
        analyze_template_call(
            &content,
            &indent,
            delta,
            has_top_level_colon,
            is_template_decl,
        )
    };
    FormattedLine { text, depth, call }
}

fn analyze_template_call(
    content: &[(&Token, bool)],
    indent: &str,
    delta: isize,
    has_top_level_colon: bool,
    is_template_decl: bool,
) -> Option<TemplateCallLine> {
    if content.len() < 4 {
        return None;
    }
    if content
        .iter()
        .any(|(token, _)| token.text.contains('\n') || token.text.contains('\r'))
    {
        return None;
    }
    if content[0].0.kind != TokenKind::Word
        || content[1].0.kind != TokenKind::Colon
        || content[2].0.kind != TokenKind::Word
        || content[3].0.kind != TokenKind::OpenParen
    {
        return None;
    }

    let open_idx = 3usize;
    let mut depth = 1usize;
    let mut close_idx = None;
    for (index, (token, _)) in content.iter().enumerate().skip(open_idx + 1) {
        match token.kind {
            TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace => {
                depth += 1;
            }
            TokenKind::CloseParen => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close_idx = Some(index);
                    break;
                }
            }
            TokenKind::CloseBracket | TokenKind::CloseBrace => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    let close_idx = close_idx?;
    if content[close_idx + 1..]
        .iter()
        .any(|(token, _)| token.kind != TokenKind::Comment)
    {
        return None;
    }
    if content[..=close_idx]
        .iter()
        .any(|(token, _)| token.kind == TokenKind::Comment)
    {
        return None;
    }

    let inner = &content[open_idx + 1..close_idx];
    let trailing_comma = inner
        .last()
        .is_some_and(|(token, _)| token.kind == TokenKind::Comma);
    let mut segments: Vec<Vec<(&Token, bool)>> = vec![Vec::new()];
    let mut nested_depth = 0usize;
    for &(token, had_space_before) in inner {
        match token.kind {
            TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace => {
                nested_depth += 1;
                segments
                    .last_mut()
                    .unwrap()
                    .push((token, had_space_before));
            }
            TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace => {
                nested_depth = nested_depth.saturating_sub(1);
                segments
                    .last_mut()
                    .unwrap()
                    .push((token, had_space_before));
            }
            TokenKind::Comma if nested_depth == 0 => {
                segments.push(Vec::new());
            }
            _ => segments
                .last_mut()
                .unwrap()
                .push((token, had_space_before)),
        }
    }
    if trailing_comma {
        segments.pop();
    }
    if segments.is_empty() || segments.iter().any(|segment| segment.is_empty()) {
        return None;
    }

    let args: Vec<String> = segments
        .iter()
        .map(|segment| {
            render_tokens_with_flags(
                segment,
                delta,
                has_top_level_colon,
                is_template_decl,
            )
        })
        .collect();
    let arg_widths = args
        .iter()
        .map(|arg| arg.chars().count())
        .collect::<Vec<_>>();
    let label = format!(
        "{indent}{}",
        render_tokens_with_flags(
            &content[..=1],
            delta,
            has_top_level_colon,
            is_template_decl,
        )
    );
    let label_width = label.chars().count();
    let open = render_tokens_with_flags(
        &content[2..=open_idx],
        delta,
        has_top_level_colon,
        is_template_decl,
    );
    let suffix = render_tokens_with_flags(
        &content[close_idx..],
        delta,
        has_top_level_colon,
        is_template_decl,
    );
    Some(TemplateCallLine {
        template_name: content[2].0.text.clone(),
        arg_count: args.len(),
        arg_widths,
        label,
        label_width,
        open,
        args,
        suffix,
        trailing_comma,
    })
}

fn align_template_call_runs(lines: &mut [FormattedLine]) {
    let mut start = 0usize;
    while start < lines.len() {
        let Some(first) = lines[start].call.as_ref() else {
            start += 1;
            continue;
        };
        let depth = lines[start].depth;
        let template_name = first.template_name.clone();
        let arg_count = first.arg_count;
        let mut end = start + 1;
        while end < lines.len() {
            let Some(call) = lines[end].call.as_ref() else {
                break;
            };
            if lines[end].depth != depth
                || call.template_name != template_name
                || call.arg_count != arg_count
            {
                break;
            }
            end += 1;
        }
        if end - start >= 2 {
            let mut max_label_width = 0usize;
            let mut max_widths = vec![0usize; arg_count];
            for line in &lines[start..end] {
                let call = line.call.as_ref().expect("call metadata");
                max_label_width = max_label_width.max(call.label_width);
                for (index, width) in call.arg_widths.iter().enumerate() {
                    max_widths[index] = max_widths[index].max(*width);
                }
            }
            for line in &mut lines[start..end] {
                let call = line.call.as_ref().expect("call metadata");
                line.text = render_aligned_template_call(call, max_label_width, &max_widths);
            }
        }
        start = end;
    }
}

fn render_aligned_template_call(
    call: &TemplateCallLine,
    max_label_width: usize,
    max_widths: &[usize],
) -> String {
    let mut output = String::new();
    output.push_str(&call.label);
    let label_padding = 1 + max_label_width.saturating_sub(call.label_width);
    output.extend(std::iter::repeat_n(' ', label_padding));
    output.push_str(&call.open);
    for (index, arg) in call.args.iter().enumerate() {
        output.push_str(arg);
        if index + 1 < call.args.len() {
            output.push(',');
            let padding = 1 + max_widths[index].saturating_sub(call.arg_widths[index]);
            output.extend(std::iter::repeat_n(' ', padding));
        } else if call.trailing_comma {
            output.push(',');
        }
    }
    output.push_str(&call.suffix);
    output
}

fn visual_width(indent: &str) -> usize {
    indent
        .chars()
        .map(|ch| if ch == '\t' { DEFAULT_INDENT_WIDTH } else { 1 })
        .sum()
}

fn update_indent_stack(stack: &mut Vec<usize>, original_indent: usize) -> usize {
    while stack.len() > 1 && original_indent < *stack.last().unwrap_or(&0) {
        stack.pop();
    }
    if original_indent > *stack.last().unwrap_or(&0) {
        stack.push(original_indent);
    }
    stack.len().saturating_sub(1)
}

fn comment_depth(stack: &[usize], original_indent: usize) -> usize {
    let top = *stack.last().unwrap_or(&0);
    if original_indent > top {
        stack.len()
    } else {
        stack
            .iter()
            .rposition(|indent| *indent <= original_indent)
            .unwrap_or(0)
    }
}

fn render_tokens_with_flags(
    tokens: &[(&Token, bool)],
    delta: isize,
    has_top_level_colon: bool,
    is_template_decl: bool,
) -> String {
    let mut output = String::new();
    let mut previous: Option<&Token> = None;
    let mut previous_was_comment = false;

    for (token, had_space_before) in tokens {
        if token.kind == TokenKind::Comment {
            let text = comment_text(&token.text);
            if !output.is_empty() {
                output.push(' ');
            }
            output.push_str(&text);
            previous = Some(token);
            previous_was_comment = true;
            continue;
        }

        let text = normalized_token_text(token);
        let needs_space = match previous {
            Some(_) if previous_was_comment => true,
            Some(prev) => needs_space(
                prev,
                token,
                *had_space_before,
                has_top_level_colon,
                is_template_decl,
            ),
            None => false,
        };

        if needs_space
            && !output.is_empty()
            && !output.ends_with(' ')
            && !output.ends_with('\n')
            && !output.ends_with('\r')
        {
            output.push(' ');
        }
        output.push_str(&shift_token_text(&text, delta));
        previous = Some(token);
        previous_was_comment = false;
    }

    output
}

fn has_top_level_colon(tokens: &[(&Token, bool)]) -> bool {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;

    for (token, _) in tokens {
        match token.kind {
            TokenKind::OpenParen => paren += 1,
            TokenKind::CloseParen => paren = paren.saturating_sub(1),
            TokenKind::OpenBracket => bracket += 1,
            TokenKind::CloseBracket => bracket = bracket.saturating_sub(1),
            TokenKind::OpenBrace => brace += 1,
            TokenKind::CloseBrace => brace = brace.saturating_sub(1),
            TokenKind::Colon if paren == 0 && bracket == 0 && brace == 0 => return true,
            _ => {}
        }
    }

    false
}

fn normalized_token_text(token: &Token) -> String {
    if token.kind == TokenKind::Word
        && (token.text.starts_with('+') || token.text.starts_with('-'))
    {
        let prefix = token.text.chars().next().unwrap_or('+');
        let rest = token.text[1..].trim_start_matches([' ', '\t']);
        if !rest.is_empty() {
            return format!("{prefix}{rest}");
        }
    }
    token.text.clone()
}

fn comment_text(text: &str) -> String {
    if text.starts_with("/*") {
        text.to_string()
    } else {
        text.trim_end_matches([' ', '\t']).to_string()
    }
}

fn needs_space(
    previous: &Token,
    current: &Token,
    had_space_before: bool,
    has_top_level_colon: bool,
    is_template_decl: bool,
) -> bool {
    use TokenKind::*;

    if matches!(current.kind, Colon | Comma | CloseBrace | CloseBracket | CloseParen) {
        return false;
    }
    if matches!(previous.kind, OpenBrace | OpenBracket | OpenParen) {
        return false;
    }
    if current.kind == OpenBrace {
        return false;
    }
    if current.kind == OpenParen {
        if matches!(previous.kind, Word) && (has_top_level_colon || is_template_decl) {
            return false;
        }
        return true;
    }
    if current.kind == OpenBracket {
        return true;
    }
    if previous.kind == Colon || previous.kind == Comma {
        return true;
    }
    if previous.kind == Operator && previous.text == ">" {
        return true;
    }
    if current.kind == Operator && current.text == ">" {
        return true;
    }
    if previous.kind == Operator
        && previous.text == "-"
        && !had_space_before
        && matches!(current.kind, Word | Network | Range)
        && current
            .text
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_digit())
    {
        return false;
    }
    if matches!(previous.kind, Operator | Unknown | Path)
        || matches!(current.kind, Operator | Unknown | Path)
    {
        return had_space_before;
    }
    true
}

fn shift_token_text(text: &str, delta: isize) -> String {
    if delta == 0 || !text.contains('\n') {
        return text.to_string();
    }

    let mut output = String::with_capacity(text.len() + 16);
    for (index, part) in text.split_inclusive('\n').enumerate() {
        if index == 0 {
            output.push_str(part);
            continue;
        }

        let body_end = part.find('\n').unwrap_or(part.len());
        let body = &part[..body_end];
        let is_blank = body
            .chars()
            .all(|ch| matches!(ch, ' ' | '\t' | '\r'));

        if is_blank {
            output.push_str(part);
            continue;
        }

        if delta > 0 {
            output.extend(std::iter::repeat_n(' ', delta as usize));
            output.push_str(part);
        } else {
            let mut chars = part.chars().peekable();
            let mut remaining = (-delta) as usize;
            while remaining > 0 {
                match chars.peek() {
                    Some(' ') | Some('\t') => {
                        chars.next();
                        remaining -= 1;
                    }
                    _ => break,
                }
            }
            output.extend(chars);
        }
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_simple_block_and_fields() {
        let source = "Server:\n  host   \"dev.local\" \n  port 8080\n";
        let formatted = format_source(source).unwrap();
        assert_eq!(
            formatted,
            "Server:\n    host \"dev.local\"\n    port 8080\n"
        );
    }

    #[test]
    fn formats_block_headers_and_typed_fields() {
        let source = concat!(
            "Base:\n",
            "  Const id > uuid 550e8400-e29b-41d4-a716-446655440000\n",
            "Dual{Base, Other}:\n",
            "  bind > ipv4 10.20.30.40\n",
            "  listen > ipv6.port [2001:db8::1]:8080\n",
        );
        let formatted = format_source(source).unwrap();
        assert_eq!(
            formatted,
            concat!(
                "Base:\n",
                "    Const id > uuid 550e8400-e29b-41d4-a716-446655440000\n",
                "Dual{Base, Other}:\n",
                "    bind > ipv4 10.20.30.40\n",
                "    listen > ipv6.port [2001:db8::1]:8080\n",
            )
        );
    }

    #[test]
    fn formats_template_decl_and_call() {
        let source = concat!(
            "Template Weapon(name > string, damage > range):\n",
            "  label name\n",
            "IronSword: Weapon(\"Iron Sword\", 5~10)\n",
        );
        let formatted = format_source(source).unwrap();
        assert_eq!(
            formatted,
            concat!(
                "Template Weapon(name > string, damage > range):\n",
                "    label name\n",
                "IronSword: Weapon(\"Iron Sword\", 5~10)\n",
            )
        );
    }

    #[test]
    fn aligns_consecutive_calls_of_the_same_template() {
        let source = concat!(
            "Template Sword(name > string, damage > range):\n",
            "    name name\n",
            "    damage damage\n",
            "\n",
            "IronSword: Sword(\"Iron\", 5~10)\n",
            "WoodSword: Sword(\"Wooden\", 7~12)\n",
            "\n",
            "Lonely: Sword(\"Lonely\", 1~2)\n",
        );
        let formatted = format_source(source).unwrap();
        assert_eq!(
            formatted,
            concat!(
                "Template Sword(name > string, damage > range):\n",
                "    name name\n",
                "    damage damage\n",
                "\n",
                "IronSword: Sword(\"Iron\",   5~10)\n",
                "WoodSword: Sword(\"Wooden\", 7~12)\n",
                "\n",
                "Lonely: Sword(\"Lonely\", 1~2)\n",
            )
        );
        assert_eq!(format_source(&formatted).unwrap(), formatted);
    }

    #[test]
    fn aligns_template_calls_with_different_label_widths() {
        let source = concat!(
            "Template Sword(name > string, damage > range):\n",
            "    name name\n",
            "IronSword: Sword(\"Iron\", 5~10)\n",
            "WoodSword: Sword(\"Wooden\", 7~12)\n",
            "LongSword: Sword(\"Long\", 1~2)\n",
            "StoneSword: Sword(\"Stone\", 1~2)\n",
            "IceSword: Sword(\"Ice\", 1~2)\n",
        );
        let formatted = format_source(source).unwrap();
        assert_eq!(
            formatted,
            concat!(
                "Template Sword(name > string, damage > range):\n",
                "    name name\n",
                "IronSword:  Sword(\"Iron\",   5~10)\n",
                "WoodSword:  Sword(\"Wooden\", 7~12)\n",
                "LongSword:  Sword(\"Long\",   1~2)\n",
                "StoneSword: Sword(\"Stone\",  1~2)\n",
                "IceSword:   Sword(\"Ice\",    1~2)\n",
            )
        );
        assert_eq!(format_source(&formatted).unwrap(), formatted);
    }

    #[test]
    fn aligns_multiple_template_arguments_and_keeps_other_groups_single_spaced() {
        let source = concat!(
            "Template Sword(name > string, damage > range, ability > bool):\n",
            "    name name\n",
            "IronSword: Sword(\"Iron\", 5~10, @true)\n",
            "WoodSword: Sword(\"Wooden\", 7~12, @false)\n",
            "Axe: Axe(\"Long Axe\", 1~2, @true)\n",
            "Other: Sword(\"Other\", 1~2, @false)\n",
        );
        let formatted = format_source(source).unwrap();
        assert_eq!(
            formatted,
            concat!(
                "Template Sword(name > string, damage > range, ability > bool):\n",
                "    name name\n",
                "IronSword: Sword(\"Iron\",   5~10, @true)\n",
                "WoodSword: Sword(\"Wooden\", 7~12, @false)\n",
                "Axe: Axe(\"Long Axe\", 1~2, @true)\n",
                "Other: Sword(\"Other\", 1~2, @false)\n",
            )
        );
        assert_eq!(format_source(&formatted).unwrap(), formatted);
    }

    #[test]
    fn formats_arrays_vectors_and_realm() {
        let source = concat!(
            "Server:\n",
            "  ports > port [\n",
            "    80,\n",
            "    443,\n",
            "  ]\n",
            "  position (1,2,3)\n",
            "  Realm \"prod\":\n",
            "    host \"prod.example.com\"\n",
        );
        let formatted = format_source(source).unwrap();
        assert_eq!(
            formatted,
            concat!(
                "Server:\n",
                "    ports > port [\n",
                "        80,\n",
                "        443,\n",
                "    ]\n",
                "    position (1, 2, 3)\n",
                "    Realm \"prod\":\n",
                "        host \"prod.example.com\"\n",
            )
        );
    }

    #[test]
    fn preserves_comments_and_directive_scope() {
        let source = concat!(
            "#allow<security.ipv4.metadata>\n",
            "Server:\n",
            "  #allow<security.port.dangerous>\n",
            "  redis > port 6379 // inline\n",
        );
        let formatted = format_source(source).unwrap();
        assert_eq!(
            formatted,
            concat!(
                "#allow<security.ipv4.metadata>\n",
                "Server:\n",
                "    #allow<security.port.dangerous>\n",
                "    redis > port 6379 // inline\n",
            )
        );
    }

    #[test]
    fn preserves_multiline_block_comment_contents() {
        let source = concat!(
            "Server:\n",
            "  /*\n",
            "    keep this indentation\n",
            "      and this\n",
            "  */\n",
            "  host \"dev\"\n",
        );
        let formatted = format_source(source).unwrap();
        assert_eq!(
            formatted,
            concat!(
                "Server:\n",
                "    /*\n",
                "    keep this indentation\n",
                "      and this\n",
                "  */\n",
                "    host \"dev\"\n",
            )
        );
    }

    #[test]
    fn formats_multiline_string_and_requires_final_newline() {
        let source = "Server:\n  motd \"\n    Welcome\n    Line 2\n  \"";
        let formatted = format_source(source).unwrap();
        assert_eq!(
            formatted,
            "Server:\n    motd \"\n      Welcome\n      Line 2\n    \"\n"
        );
    }

    #[test]
    fn preserves_crlf_and_is_idempotent() {
        let source = "Server:\r\n  host \"dev\"\r\n";
        let formatted = format_source(source).unwrap();
        assert_eq!(formatted, "Server:\r\n    host \"dev\"\r\n");
        assert_eq!(format_source(&formatted).unwrap(), formatted);
    }

    #[test]
    fn rejects_unknown_tokens_and_unbalanced_brackets() {
        let error = format_source("Server:\n    motd \"unclosed\n").unwrap_err();
        assert_eq!(error.line, 2);
        let error = format_source("Server:\n    ports [80, 443\n").unwrap_err();
        assert_eq!(error.line, 2);
    }
}

