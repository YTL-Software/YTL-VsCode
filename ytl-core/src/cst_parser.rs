use crate::lexer::{Token, TokenKind};
use crate::syntax::{YtlKind, YtlLanguage};
use rowan::{GreenNode, GreenNodeBuilder, Language};

fn is_trivia(kind: &TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Whitespace | TokenKind::Newline | TokenKind::Comment
    )
}

fn next_meaningful_on_line(tokens: &[Token], mut idx: usize, line: usize) -> Option<usize> {
    while idx < tokens.len() && tokens[idx].line == line {
        if !is_trivia(&tokens[idx].kind) {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

fn next_meaningful(tokens: &[Token], mut idx: usize) -> Option<usize> {
    while idx < tokens.len() {
        if !is_trivia(&tokens[idx].kind) {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

#[derive(Default, PartialEq, Eq)]
enum ParamState {
    #[default]
    Name,
    AfterName,
    Type,
}

fn find_matching_paren(tokens: &[Token], open_idx: usize) -> Option<usize> {
    if tokens.get(open_idx)?.kind != TokenKind::OpenParen {
        return None;
    }

    let mut depth = 0usize;
    for (idx, token) in tokens.iter().enumerate().skip(open_idx) {
        match token.kind {
            TokenKind::OpenParen => depth += 1,
            TokenKind::CloseParen => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }

    None
}

fn flush_array_element(
    builder: &mut GreenNodeBuilder,
    element: &mut String,
    pending_ws: &mut String,
    has_element: &mut bool,
) {
    if *has_element && !element.is_empty() {
        builder.token(YtlLanguage::kind_to_raw(YtlKind::FieldValue), element);
        element.clear();
    }
    *has_element = false;
    if !pending_ws.is_empty() {
        builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), pending_ws);
        pending_ws.clear();
    }
}

fn parse_field_tail(
    builder: &mut GreenNodeBuilder,
    tokens: &[Token],
    start_j: usize,
    line: usize,
) -> usize {
    let mut j = start_j;
    let mut found_type_arrow = false;
    let mut combined_value = String::new();
    let mut array_start: Option<usize> = None;

    while j < tokens.len() && tokens[j].line == line {
        let t = &tokens[j];
        if t.kind == TokenKind::Comment {
            if found_type_arrow {
                if !combined_value.is_empty() {
                    builder.token(
                        YtlLanguage::kind_to_raw(YtlKind::FieldValue),
                        &combined_value,
                    );
                    combined_value.clear();
                }
                builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
            } else {
                builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
            }
        } else if is_trivia(&t.kind) {
            if found_type_arrow {
                combined_value.push_str(&t.text);
            } else {
                builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
            }
        } else if t.text == ">" {
            found_type_arrow = true;
            combined_value.push_str(&t.text);
        } else if found_type_arrow {
            combined_value.push_str(&t.text);
            if t.kind == TokenKind::OpenBracket {
                j += 1;
                array_start = Some(j);
                break;
            }
        } else if t.kind == TokenKind::OpenBracket {
            builder.token(YtlLanguage::kind_to_raw(YtlKind::FieldValue), &t.text);
            j += 1;
            array_start = Some(j);
            break;
        } else if t.kind == TokenKind::Reference {
            builder.token(YtlLanguage::kind_to_raw(YtlKind::Reference), &t.text);
        } else if t.kind == TokenKind::Regex {
            builder.token(YtlLanguage::kind_to_raw(YtlKind::FieldValue), &t.text);
        } else {
            builder.token(YtlLanguage::kind_to_raw(YtlKind::FieldValue), &t.text);
        }
        j += 1;
    }

    if !combined_value.is_empty() {
        builder.token(
            YtlLanguage::kind_to_raw(YtlKind::FieldValue),
            &combined_value,
        );
    }

    if let Some(mut k) = array_start {
        let mut depth = 1usize;
        let mut element = String::new();
        let mut pending_ws = String::new();
        let mut has_element = false;

        while k < tokens.len() {
            let t = &tokens[k];
            match t.kind {
                TokenKind::Whitespace => {
                    if has_element {
                        pending_ws.push_str(&t.text);
                    } else {
                        builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
                    }
                }
                TokenKind::Newline | TokenKind::Comma | TokenKind::Comment => {
                    flush_array_element(builder, &mut element, &mut pending_ws, &mut has_element);
                    builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
                }
                TokenKind::OpenBracket => {
                    depth += 1;
                    if has_element {
                        element.push_str(&pending_ws);
                    }
                    pending_ws.clear();
                    element.push_str(&t.text);
                    has_element = true;
                }
                TokenKind::CloseBracket => {
                    if depth == 1 {
                        flush_array_element(
                            builder,
                            &mut element,
                            &mut pending_ws,
                            &mut has_element,
                        );
                        builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
                        k += 1;
                        break;
                    } else {
                        depth -= 1;
                        if has_element {
                            element.push_str(&pending_ws);
                        }
                        pending_ws.clear();
                        element.push_str(&t.text);
                        has_element = true;
                    }
                }
                _ => {
                    if has_element {
                        element.push_str(&pending_ws);
                    }
                    pending_ws.clear();
                    element.push_str(&t.text);
                    has_element = true;
                }
            }
            k += 1;
        }

        if k >= tokens.len() {
            flush_array_element(builder, &mut element, &mut pending_ws, &mut has_element);
        }
        j = k;
    }

    j
}

pub fn parse_to_cst(tokens: &[Token]) -> GreenNode {
    let mut builder = GreenNodeBuilder::new();
    builder.start_node(YtlLanguage::kind_to_raw(YtlKind::Root));

    let mut block_stack: Vec<usize> = Vec::new();
    let mut i = 0;
    let mut last_line = 0;

    while i < tokens.len() {
        let token = &tokens[i];

        if is_trivia(&token.kind) {
            builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &token.text);
            i += 1;
            continue;
        }

        let is_stray_include =
            token.kind == TokenKind::Word && token.text == "Include" && !block_stack.is_empty();

        if !is_stray_include
            && token.line > last_line
            && !block_stack.is_empty()
            && token.char <= *block_stack.last().unwrap()
        {
            while !block_stack.is_empty() && token.char <= *block_stack.last().unwrap() {
                builder.finish_node();
                block_stack.pop();
            }
        }
        last_line = token.line;

        match token.kind {
            TokenKind::Word => {
                if token.text == "Template" {
                    let parsed = next_meaningful_on_line(tokens, i + 1, token.line)
                        .filter(|&name_idx| tokens[name_idx].kind == TokenKind::Word)
                        .and_then(|name_idx| {
                            next_meaningful(tokens, name_idx + 1)
                                .filter(|&open_idx| tokens[open_idx].kind == TokenKind::OpenParen)
                                .and_then(|open_idx| {
                                    find_matching_paren(tokens, open_idx).map(|close_idx| {
                                        let close_line = tokens[close_idx].line;
                                        let colon_idx = next_meaningful_on_line(
                                            tokens,
                                            close_idx + 1,
                                            close_line,
                                        )
                                        .filter(|&colon_idx| {
                                            tokens[colon_idx].kind == TokenKind::Colon
                                        });
                                        (name_idx, open_idx, close_idx, colon_idx)
                                    })
                                })
                        });

                    if let Some((name_idx, open_idx, close_idx, colon_idx)) = parsed {
                        builder.start_node(YtlLanguage::kind_to_raw(YtlKind::TemplateDecl));
                        builder.token(
                            YtlLanguage::kind_to_raw(YtlKind::TemplateKeyword),
                            &token.text,
                        );

                        for t in &tokens[i + 1..name_idx] {
                            builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
                        }
                        builder.token(
                            YtlLanguage::kind_to_raw(YtlKind::TemplateName),
                            &tokens[name_idx].text,
                        );
                        for t in &tokens[name_idx + 1..open_idx] {
                            builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
                        }

                        builder.start_node(YtlLanguage::kind_to_raw(YtlKind::TemplateParams));
                        builder.token(
                            YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                            &tokens[open_idx].text,
                        );
                        let mut state = ParamState::Name;
                        for t in &tokens[open_idx + 1..close_idx] {
                            match t.kind {
                                TokenKind::Comma => {
                                    builder
                                        .token(YtlLanguage::kind_to_raw(YtlKind::Comma), &t.text);
                                    state = ParamState::Name;
                                }
                                TokenKind::Word | TokenKind::Range if state == ParamState::Name => {
                                    builder.token(
                                        YtlLanguage::kind_to_raw(YtlKind::TemplateParam),
                                        &t.text,
                                    );
                                    state = ParamState::AfterName;
                                }
                                TokenKind::Operator
                                    if state == ParamState::AfterName && t.text == ">" =>
                                {
                                    builder.token(
                                        YtlLanguage::kind_to_raw(YtlKind::TemplateParamTypeMarker),
                                        &t.text,
                                    );
                                    state = ParamState::Type;
                                }
                                TokenKind::Word if state == ParamState::Type => {
                                    builder.token(
                                        YtlLanguage::kind_to_raw(YtlKind::TemplateParamType),
                                        &t.text,
                                    );
                                    state = ParamState::AfterName;
                                }
                                _ => builder
                                    .token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text),
                            }
                        }
                        builder.token(
                            YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                            &tokens[close_idx].text,
                        );
                        builder.finish_node();

                        if let Some(colon_idx) = colon_idx {
                            for t in &tokens[close_idx + 1..=colon_idx] {
                                builder
                                    .token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
                            }
                            i = colon_idx + 1;
                        } else {
                            let close_line = tokens[close_idx].line;
                            let mut j = close_idx + 1;
                            while j < tokens.len() && tokens[j].line == close_line {
                                builder.token(
                                    YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                    &tokens[j].text,
                                );
                                j += 1;
                            }
                            i = j;
                        }

                        block_stack.push(token.char);
                        continue;
                    }
                }

                if let Some(next_idx) = next_meaningful_on_line(tokens, i + 1, token.line) {
                    let next = &tokens[next_idx];

                    if next.kind == TokenKind::OpenBrace {
                        let mut j = next_idx + 1;
                        while j < tokens.len() && tokens[j].kind != TokenKind::CloseBrace {
                            j += 1;
                        }
                        let after_brace = if j < tokens.len() {
                            next_meaningful_on_line(tokens, j + 1, token.line)
                        } else {
                            None
                        };

                        if let Some(colon_idx) = after_brace {
                            if tokens[colon_idx].kind == TokenKind::Colon {
                                builder.start_node(YtlLanguage::kind_to_raw(YtlKind::Block));
                                builder.token(
                                    YtlLanguage::kind_to_raw(YtlKind::BlockName),
                                    &token.text,
                                );

                                for t in &tokens[i + 1..next_idx] {
                                    builder.token(
                                        YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                        &t.text,
                                    );
                                }

                                builder.start_node(YtlLanguage::kind_to_raw(YtlKind::BlockParents));
                                let mut k = next_idx;
                                while k <= j && k < tokens.len() {
                                    if tokens[k].kind == TokenKind::Word {
                                        builder.token(
                                            YtlLanguage::kind_to_raw(YtlKind::BlockName),
                                            &tokens[k].text,
                                        );
                                    } else {
                                        builder.token(
                                            YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                            &tokens[k].text,
                                        );
                                    }
                                    k += 1;
                                }
                                builder.finish_node();

                                for t in &tokens[j + 1..=colon_idx] {
                                    builder.token(
                                        YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                        &t.text,
                                    );
                                }

                                block_stack.push(token.char);
                                i = colon_idx + 1;
                                continue;
                            }
                        }
                    }
                    // === БЛОК ДЛЯ МУЛЬТИОБЪЯВЛЕНИЯ ===
                    else if next.kind == TokenKind::Comma {
                        let mut temp_idx = next_idx;
                        let mut colon_idx = None;
                        let mut open_brace_idx = None;
                        let mut close_brace_idx = None;

                        while temp_idx < tokens.len() && tokens[temp_idx].line == token.line {
                            if tokens[temp_idx].kind == TokenKind::Colon {
                                colon_idx = Some(temp_idx);
                                break;
                            }
                            if tokens[temp_idx].kind == TokenKind::OpenBrace {
                                open_brace_idx = Some(temp_idx);
                                let mut j = temp_idx + 1;
                                while j < tokens.len() && tokens[j].kind != TokenKind::CloseBrace {
                                    j += 1;
                                }
                                if j < tokens.len() {
                                    close_brace_idx = Some(j);
                                }
                            }
                            temp_idx += 1;
                        }

                        if let Some(c_idx) = colon_idx {
                            builder.start_node(YtlLanguage::kind_to_raw(YtlKind::Block));

                            // `}` found after the declaration colon is not a parent
                            // list terminator; treat the `{...` as malformed tail.
                            if close_brace_idx.map_or(false, |cb| cb > c_idx) {
                                close_brace_idx = None;
                            }

                            // 1. Первое имя
                            builder
                                .token(YtlLanguage::kind_to_raw(YtlKind::BlockName), &token.text);

                            // 2. Всё до открывающей скобки
                            let names_end = open_brace_idx.unwrap_or(c_idx);

                            let mut k = i + 1;
                            while k < names_end {
                                let t = &tokens[k];
                                if is_trivia(&t.kind) {
                                    builder.token(
                                        YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                        &t.text,
                                    );
                                } else if t.kind == TokenKind::Comma {
                                    builder
                                        .token(YtlLanguage::kind_to_raw(YtlKind::Comma), &t.text);
                                } else if t.kind == TokenKind::Word {
                                    builder.token(
                                        YtlLanguage::kind_to_raw(YtlKind::BlockName),
                                        &t.text,
                                    );
                                } else {
                                    builder.token(
                                        YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                        &t.text,
                                    );
                                }
                                k += 1;
                            }

                            // 3. Если есть фигурные скобки
                            let mut tail_start = names_end;
                            if let (Some(ob_idx), Some(cb_idx)) = (open_brace_idx, close_brace_idx)
                            {
                                builder.start_node(YtlLanguage::kind_to_raw(YtlKind::BlockParents));
                                let mut k = ob_idx;
                                while k <= cb_idx && k < tokens.len() {
                                    if tokens[k].kind == TokenKind::Word {
                                        builder.token(
                                            YtlLanguage::kind_to_raw(YtlKind::BlockName),
                                            &tokens[k].text,
                                        );
                                    } else {
                                        builder.token(
                                            YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                            &tokens[k].text,
                                        );
                                    }
                                    k += 1;
                                }
                                builder.finish_node();
                                tail_start = cb_idx + 1;
                            }

                            // 4. Всё до двоеточия (trivia, комментарии или хвост
                            // незакрытого `{...`) должно сохраниться без потерь.
                            for t in &tokens[tail_start..=c_idx] {
                                builder
                                    .token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
                            }

                            block_stack.push(token.char);
                            i = c_idx + 1;
                            continue;
                        }
                    } else if next.kind == TokenKind::Colon {
                        let call = next_meaningful_on_line(tokens, next_idx + 1, token.line)
                            .filter(|&name_idx| tokens[name_idx].kind == TokenKind::Word)
                            .and_then(|name_idx| {
                                next_meaningful(tokens, name_idx + 1)
                                    .filter(|&open_idx| {
                                        tokens[open_idx].kind == TokenKind::OpenParen
                                    })
                                    .and_then(|open_idx| {
                                        find_matching_paren(tokens, open_idx)
                                            .map(|close_idx| (name_idx, open_idx, close_idx))
                                    })
                            });

                        builder.start_node(YtlLanguage::kind_to_raw(YtlKind::Block));
                        builder.token(YtlLanguage::kind_to_raw(YtlKind::BlockName), &token.text);
                        for t in &tokens[i + 1..=next_idx] {
                            builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
                        }

                        if let Some((name_idx, open_idx, close_idx)) = call {
                            builder.start_node(YtlLanguage::kind_to_raw(YtlKind::TemplateCall));
                            for t in &tokens[next_idx + 1..name_idx] {
                                builder
                                    .token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
                            }
                            builder.token(
                                YtlLanguage::kind_to_raw(YtlKind::TemplateCallName),
                                &tokens[name_idx].text,
                            );
                            for t in &tokens[name_idx + 1..open_idx] {
                                builder
                                    .token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
                            }

                            builder.start_node(YtlLanguage::kind_to_raw(YtlKind::TemplateArgs));
                            builder.token(
                                YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                &tokens[open_idx].text,
                            );
                            for t in &tokens[open_idx + 1..close_idx] {
                                match t.kind {
                                    TokenKind::Comma => {
                                        builder.token(
                                            YtlLanguage::kind_to_raw(YtlKind::Comma),
                                            &t.text,
                                        );
                                    }
                                    TokenKind::Whitespace
                                    | TokenKind::Newline
                                    | TokenKind::Comment => {
                                        builder.token(
                                            YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                            &t.text,
                                        );
                                    }
                                    _ => {
                                        builder.token(
                                            YtlLanguage::kind_to_raw(YtlKind::TemplateArg),
                                            &t.text,
                                        );
                                    }
                                }
                            }
                            builder.token(
                                YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                &tokens[close_idx].text,
                            );
                            builder.finish_node();
                            builder.finish_node();

                            block_stack.push(token.char);
                            i = close_idx + 1;
                            continue;
                        }

                        block_stack.push(token.char);
                        i = next_idx + 1;
                        continue;
                    } else if matches!(
                        next.kind,
                        TokenKind::Word
                            | TokenKind::Network
                            | TokenKind::OpenParen
                            | TokenKind::OpenBracket
                            | TokenKind::StringLiteral
                            | TokenKind::Range
                            | TokenKind::EnvVar
                            | TokenKind::Reference
                            | TokenKind::Url
                            | TokenKind::IpV6
                            | TokenKind::Path
                            | TokenKind::Operator
                            | TokenKind::Regex
                    ) {
                        if token.text == "Const" {
                            builder.start_node(YtlLanguage::kind_to_raw(YtlKind::ConstKeyword));
                            builder
                                .token(YtlLanguage::kind_to_raw(YtlKind::FieldName), &token.text);

                            for t in &tokens[i + 1..next_idx] {
                                builder
                                    .token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &t.text);
                            }
                            builder.token(
                                YtlLanguage::kind_to_raw(YtlKind::FieldName),
                                &tokens[next_idx].text,
                            );

                            let j =
                                parse_field_tail(&mut builder, tokens, next_idx + 1, token.line);
                            builder.finish_node();
                            i = j;
                            continue;
                        } else if token.text == "Realm" {
                            builder.start_node(YtlLanguage::kind_to_raw(YtlKind::Realm));
                            builder
                                .token(YtlLanguage::kind_to_raw(YtlKind::BlockName), &token.text);

                            let mut j = i + 1;
                            while j < tokens.len() && tokens[j].line == token.line {
                                if is_trivia(&tokens[j].kind) || tokens[j].kind == TokenKind::Colon
                                {
                                    builder.token(
                                        YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                        &tokens[j].text,
                                    );
                                } else {
                                    builder.token(
                                        YtlLanguage::kind_to_raw(YtlKind::BlockName),
                                        &tokens[j].text,
                                    );
                                }
                                j += 1;
                            }

                            block_stack.push(token.char);
                            i = j;
                            continue;
                        } else if token.text == "Include" {
                            builder.start_node(YtlLanguage::kind_to_raw(YtlKind::Field));
                            builder
                                .token(YtlLanguage::kind_to_raw(YtlKind::FieldName), &token.text);

                            let mut j = i + 1;
                            let mut path = String::new();
                            let mut pending_ws = String::new();
                            let mut has_path = false;

                            while j < tokens.len() && tokens[j].line == token.line {
                                let t = &tokens[j];
                                match t.kind {
                                    TokenKind::Whitespace | TokenKind::Newline => {
                                        if has_path {
                                            pending_ws.push_str(&t.text);
                                        } else {
                                            builder.token(
                                                YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                                &t.text,
                                            );
                                        }
                                    }
                                    TokenKind::Comment => {
                                        if has_path {
                                            builder.token(
                                                YtlLanguage::kind_to_raw(YtlKind::FieldValue),
                                                &path,
                                            );
                                            path.clear();
                                            if !pending_ws.is_empty() {
                                                builder.token(
                                                    YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                                    &pending_ws,
                                                );
                                                pending_ws.clear();
                                            }
                                            has_path = false;
                                        }
                                        builder.token(
                                            YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                            &t.text,
                                        );
                                    }
                                    _ => {
                                        if has_path {
                                            path.push_str(&pending_ws);
                                        }
                                        pending_ws.clear();
                                        path.push_str(&t.text);
                                        has_path = true;
                                    }
                                }
                                j += 1;
                            }

                            if has_path {
                                builder.token(YtlLanguage::kind_to_raw(YtlKind::FieldValue), &path);
                            }
                            if !pending_ws.is_empty() {
                                builder.token(
                                    YtlLanguage::kind_to_raw(YtlKind::Whitespace),
                                    &pending_ws,
                                );
                            }

                            builder.finish_node();
                            i = j;
                            continue;
                        }

                        // ОБЫЧНОЕ ПОЛЕ
                        builder.start_node(YtlLanguage::kind_to_raw(YtlKind::Field));
                        builder.token(YtlLanguage::kind_to_raw(YtlKind::FieldName), &token.text);

                        let j = parse_field_tail(&mut builder, tokens, i + 1, token.line);

                        builder.finish_node();
                        i = j;
                        continue;
                    }
                }
                builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &token.text);
                i += 1;
            }
            _ => {
                builder.token(YtlLanguage::kind_to_raw(YtlKind::Whitespace), &token.text);
                i += 1;
            }
        }
    }

    while !block_stack.is_empty() {
        builder.finish_node();
        block_stack.pop();
    }
    builder.finish_node();

    builder.finish()
}
