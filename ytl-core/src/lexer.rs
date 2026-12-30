#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    OpenBrace,
    CloseBrace,
    OpenBracket,
    CloseBracket,
    OpenParen,
    CloseParen,
    Word,
    Network,
    Colon,
    Operator,
    Comma,
    StringLiteral,
    Range,
    Path,
    EnvVar,     // $DB_HOST
    Reference,  // *Block.field
    Url,        // https://... или ytl://...
    IpV6,       // [::1]:8080
    Whitespace, // пробелы и табы
    Newline,    // \n или \r\n
    Comment,    // // ...
    Unknown,    // любой другой символ, чтобы не терять байты
    Regex,
    HexColor,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub text: String,
    pub line: usize,
    pub char: usize,
}

pub fn tokenize(text: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut chars = text.char_indices().peekable();
    let mut line_idx = 0;
    let mut char_idx = 0;

    while let Some(&(byte_idx, ch)) = chars.peek() {
        let rest = &text[byte_idx..];

        // 1. ПЕРЕНОСЫ СТРОК (\r\n или \n)
        if ch == '\r' || ch == '\n' {
            let start_char = char_idx;
            let mut nl = String::new();
            if ch == '\r' {
                nl.push('\r');
                chars.next();
                if let Some(&(_, '\n')) = chars.peek() {
                    nl.push('\n');
                    chars.next();
                }
            } else {
                nl.push('\n');
                chars.next();
            }
            tokens.push(Token {
                kind: TokenKind::Newline,
                text: nl,
                line: line_idx,
                char: start_char,
            });
            line_idx += 1;
            char_idx = 0;
        }
        // 2. ПРОБЕЛЫ И ТАБЫ
        else if ch == ' ' || ch == '\t' {
            let start_char = char_idx;
            let mut ws = String::new();
            while let Some(&(_, c)) = chars.peek() {
                if c == ' ' || c == '\t' {
                    ws.push(c);
                    chars.next();
                    char_idx += 1;
                } else {
                    break;
                }
            }
            tokens.push(Token {
                kind: TokenKind::Whitespace,
                text: ws,
                line: line_idx,
                char: start_char,
            });
        }
        // 3. КОММЕНТАРИИ (//... и /* ... */ и #...)
        else if (rest.starts_with("//") && is_slash_comment(char_idx, &text[..byte_idx]))
            || rest.starts_with("/*")
            || (ch == '#' && is_hash_comment(rest))
        {
            let start_char = char_idx;
            let mut comment = String::new();

            if ch == '#' {
                // Комментарий через решетку
                comment.push('#');
                chars.next();
                char_idx += 1;
                while let Some(&(_, c)) = chars.peek() {
                    if c != '\r' && c != '\n' {
                        comment.push(c);
                        chars.next();
                        char_idx += 1;
                    } else {
                        break;
                    }
                }
            } else if rest.starts_with("/*") {
                // Блочный комментарий
                comment.push_str("/*");
                chars.next(); // съедаем /
                chars.next(); // съедаем *
                char_idx += 2;

                while let Some(&(_, c)) = chars.peek() {
                    comment.push(c);
                    chars.next();
                    char_idx += 1;
                    if c == '*' && chars.peek().map_or(false, |&(_, next_c)| next_c == '/') {
                        comment.push('/');
                        chars.next();
                        char_idx += 1;
                        break;
                    }
                    if c == '\n' {
                        line_idx += 1;
                        char_idx = 0;
                    }
                }
            } else {
                // Строчный комментарий //
                while let Some(&(_, c)) = chars.peek() {
                    if c != '\r' && c != '\n' {
                        comment.push(c);
                        chars.next();
                        char_idx += 1;
                    } else {
                        break;
                    }
                }
            }

            tokens.push(Token {
                kind: TokenKind::Comment,
                text: comment,
                line: line_idx,
                char: start_char,
            });
        } else if ch == '#' && is_hex_color_literal(rest) {
            let start_char = char_idx;
            let mut color = String::new();
            color.push('#');
            chars.next();
            char_idx += 1;
            while let Some(&(_, c)) = chars.peek() {
                if c.is_ascii_hexdigit() {
                    color.push(c);
                    chars.next();
                    char_idx += 1;
                } else {
                    break;
                }
            }
            tokens.push(Token {
                kind: TokenKind::HexColor,
                text: color,
                line: line_idx,
                char: start_char,
            });
        }
        // 4. URL И YTL-ПУТИ (http://, https://, ytl://)
        else if rest.starts_with("http://")
            || rest.starts_with("https://")
            || rest.starts_with("ytl://")
        {
            let start_char = char_idx;
            let mut url = String::new();
            let mut bracket_depth = 0usize;
            while let Some(&(_, c)) = chars.peek() {
                if c.is_whitespace() || c == ',' || c == '}' {
                    break;
                }
                if c == ']' && bracket_depth == 0 {
                    break;
                }
                url.push(c);
                chars.next();
                char_idx += 1;
                if c == '[' {
                    bracket_depth += 1;
                } else if c == ']' {
                    bracket_depth -= 1;
                }
            }
            tokens.push(Token {
                kind: TokenKind::Url,
                text: url,
                line: line_idx,
                char: start_char,
            });
        }
        // 5. ENV ($VAR)
        else if ch == '$' {
            let start_char = char_idx;
            let mut env = String::new();
            env.push('$');
            chars.next();
            char_idx += 1;
            while let Some(&(_, c)) = chars.peek() {
                if c.is_alphanumeric() || c == '_' || c == ':' || c == '-' {
                    env.push(c);
                    chars.next();
                    char_idx += 1;
                } else {
                    break;
                }
            }
            tokens.push(Token {
                kind: TokenKind::EnvVar,
                text: env,
                line: line_idx,
                char: start_char,
            });
        }
        // 5.4. ССЫЛКИ НА ПОЛЯ (*Block.field, *Block.SubBlock.field)
        else if ch == '*' && looks_like_field_reference(rest) {
            let start_char = char_idx;
            let mut reference = String::new();
            reference.push('*');
            chars.next();
            char_idx += 1;
            while let Some(&(_, c)) = chars.peek() {
                if is_reference_ident_char(c) || c == '.' {
                    reference.push(c);
                    chars.next();
                    char_idx += 1;
                } else {
                    break;
                }
            }
            tokens.push(Token {
                kind: TokenKind::Reference,
                text: reference,
                line: line_idx,
                char: start_char,
            });
        }
        // 5.5. РЕГУЛЯРНЫЕ ВЫРАЖЕНИЯ (y'...')
        else if rest.starts_with("y'") {
            let start_char = char_idx;
            let mut regex = String::new();
            regex.push('y');
            regex.push('\'');
            chars.next(); // y
            chars.next(); // '
            char_idx += 2;

            let mut closed = false;
            while let Some(&(_, c)) = chars.peek() {
                if c == '\n' || c == '\r' {
                    break;
                }
                regex.push(c);
                chars.next();
                char_idx += 1;
                if c == '\'' {
                    closed = true;
                    break;
                }
            }

            if closed {
                tokens.push(Token {
                    kind: TokenKind::Regex,
                    text: regex,
                    line: line_idx,
                    char: start_char,
                });
            } else {
                tokens.push(Token {
                    kind: TokenKind::Unknown,
                    text: regex,
                    line: line_idx,
                    char: start_char,
                });
            }
        }
        // 6. СТРОКИ В КАВЫЧКАХ
        else if ch == '"' || ch == '\'' {
            let quote = ch;
            let start_char = char_idx;
            let start_line = line_idx;
            let mut string = String::new();
            string.push(quote);
            chars.next();
            char_idx += 1;

            let mut closed = false;
            let mut escaped = false;
            while let Some(&(_, c)) = chars.peek() {
                string.push(c);
                chars.next();
                if c == '\n' {
                    line_idx += 1;
                    char_idx = 0;
                } else {
                    char_idx += 1;
                }

                if escaped {
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                } else if c == quote {
                    closed = true;
                    break;
                }
            }

            if closed {
                tokens.push(Token {
                    kind: TokenKind::StringLiteral,
                    text: string,
                    line: start_line,
                    char: start_char,
                });
            } else {
                // Если кавычка не закрыта, отдаем как Unknown, чтобы не ломать парсер
                tokens.push(Token {
                    kind: TokenKind::Unknown,
                    text: string,
                    line: start_line,
                    char: start_char,
                });
            }
        }
        // 7. ПУТИ (C:\... и /usr/...)
        else if (ch.is_alphabetic()
            && rest.split_whitespace().next().unwrap_or("").contains(":\\"))
            || ch == '/'
        {
            let start_char = char_idx;
            let mut path = String::new();
            while let Some(&(_, c)) = chars.peek() {
                if !c.is_whitespace() && c != ',' && c != ']' && c != '}' {
                    path.push(c);
                    chars.next();
                    char_idx += 1;
                } else {
                    break;
                }
            }
            tokens.push(Token {
                kind: TokenKind::Path,
                text: path,
                line: line_idx,
                char: start_char,
            });
        }
        // 8. IPv6 ([::1]:8080) ИЛИ МАССИВ ([1.1.1.1, ...])
        else if ch == '[' {
            let rest_of_line = rest.split('\n').next().unwrap_or("");
            let is_ipv6 = if let Some(close_bracket_idx) = rest_of_line.find(']') {
                let inside_brackets = &rest_of_line[1..close_bracket_idx];
                let after_brackets = &rest_of_line[close_bracket_idx + 1..];
                inside_brackets.contains(':')
                    && !inside_brackets.contains(',')
                    && !inside_brackets.contains('[')
                    && !inside_brackets.chars().any(char::is_whitespace)
                    && (after_brackets
                        .strip_prefix(':')
                        .is_some_and(|p| p.chars().next().is_some_and(|c| c.is_ascii_digit()))
                        || after_brackets
                            .strip_prefix('/')
                            .is_some_and(|p| p.chars().next().is_some_and(|c| c.is_ascii_digit())))
            } else {
                false
            };

            if is_ipv6 {
                let start_char = char_idx;
                let mut ipv6 = String::new();
                ipv6.push('[');
                chars.next();
                char_idx += 1;
                while let Some(&(_, c)) = chars.peek() {
                    if c == '\n' || c == '\r' {
                        break;
                    }
                    ipv6.push(c);
                    chars.next();
                    char_idx += 1;
                    if c == ']' {
                        break;
                    }
                }
                if let Some(&(_, ':')) = chars.peek() {
                    ipv6.push(':');
                    chars.next();
                    char_idx += 1;
                    while let Some(&(_, c)) = chars.peek() {
                        if c.is_ascii_digit() {
                            ipv6.push(c);
                            chars.next();
                            char_idx += 1;
                        } else {
                            break;
                        }
                    }
                } else if let Some(&(_, '/')) = chars.peek() {
                    ipv6.push('/');
                    chars.next();
                    char_idx += 1;
                    while let Some(&(_, c)) = chars.peek() {
                        if c.is_ascii_digit() {
                            ipv6.push(c);
                            chars.next();
                            char_idx += 1;
                        } else {
                            break;
                        }
                    }
                    if let Some(&(_, ':')) = chars.peek() {
                        ipv6.push(':');
                        chars.next();
                        char_idx += 1;
                        while let Some(&(_, c)) = chars.peek() {
                            if c.is_ascii_digit() {
                                ipv6.push(c);
                                chars.next();
                                char_idx += 1;
                            } else {
                                break;
                            }
                        }
                    }
                }
                tokens.push(Token {
                    kind: TokenKind::IpV6,
                    text: ipv6,
                    line: line_idx,
                    char: start_char,
                });
            } else {
                tokens.push(Token {
                    kind: TokenKind::OpenBracket,
                    text: "[".to_string(),
                    line: line_idx,
                    char: char_idx,
                });
                chars.next();
                char_idx += 1;
            }
        }
        else if (ch.is_ascii_hexdigit() || ch == ':')
            && let Some(ipv6) = unbracketed_ipv6_prefix(rest)
        {
            let start_char = char_idx;
            let net = ipv6.to_string();
            for _ in net.chars() {
                chars.next();
                char_idx += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Network,
                text: net,
                line: line_idx,
                char: start_char,
            });
        }
        // 9. СЛОВА (ВКЛЮЧАЯ +ip, + ip)
        else if ch.is_alphabetic()
            || ch == '_'
            || ch == '@'
            || (ch == '+' && starts_append_field(rest))
            || (ch == '-' && starts_removal_field(rest) && at_field_start(&tokens))
        {
            let start_char = char_idx;
            let after_typed_arrow = tokens
                .iter()
                .rev()
                .find(|t| {
                    !matches!(
                        t.kind,
                        TokenKind::Whitespace | TokenKind::Newline | TokenKind::Comment
                    )
                })
                .is_some_and(|t| t.kind == TokenKind::Operator && t.text == ">");
            let mut word = String::new();
            if ch == '+' || ch == '-' {
                word.push(ch);
                chars.next();
                char_idx += 1;
                while let Some(&(_, c)) = chars.peek() {
                    if matches!(c, ' ' | '\t') {
                        word.push(c);
                        chars.next();
                        char_idx += 1;
                    } else {
                        break;
                    }
                }
            }
            while let Some(&(_, c)) = chars.peek() {
                if c.is_alphanumeric()
                    || c == '_'
                    || c == '@'
                    || c == '+'
                    || c == '~'
                    || (c == '.' && after_typed_arrow)
                {
                    word.push(c);
                    chars.next();
                    char_idx += 1;
                } else {
                    break;
                }
            }
            let kind = if word.contains('~') {
                TokenKind::Range
            } else {
                TokenKind::Word
            };
            tokens.push(Token {
                kind,
                text: word,
                line: line_idx,
                char: start_char,
            });
        }
        // 10. ЧИСЛА, СЕТИ, ДИАПАЗОНЫ
        else if ch.is_ascii_digit() || ch == '~' {
            let start_char = char_idx;
            let mut net = String::new();
            while let Some(&(_, c)) = chars.peek() {
                if c.is_ascii_alphanumeric()
                    || c == '.'
                    || c == ':'
                    || c == '/'
                    || c == '-'
                    || c == '~'
                    || c == '_'
                    || c == '%'
                {
                    net.push(c);
                    chars.next();
                    char_idx += 1;
                } else {
                    break;
                }
            }
            let kind = if net.contains('~') {
                TokenKind::Range
            } else if net.contains('%') {
                TokenKind::Word
            } else {
                let dot_count = net.matches('.').count();
                let is_network = net.contains(':') || net.contains('/') || dot_count >= 2;
                if is_network {
                    TokenKind::Network
                } else {
                    TokenKind::Word
                }
            };
            tokens.push(Token {
                kind,
                text: net,
                line: line_idx,
                char: start_char,
            });
        }
        // 11. ОСТАЛЬНЫЕ СИМВОЛЫ
        else {
            let kind = match ch {
                '{' => TokenKind::OpenBrace,
                '}' => TokenKind::CloseBrace,
                '[' => TokenKind::OpenBracket,
                ']' => TokenKind::CloseBracket,
                '(' => TokenKind::OpenParen,
                ')' => TokenKind::CloseParen,
                ':' => TokenKind::Colon,
                '+' | '-' | '*' | '/' | '>' | '<' => TokenKind::Operator,
                ',' => TokenKind::Comma,
                _ => TokenKind::Unknown,
            };
            tokens.push(Token {
                kind,
                text: ch.to_string(),
                line: line_idx,
                char: char_idx,
            });
            chars.next();
            char_idx += 1;
        }
    }
    tokens
}

fn unbracketed_ipv6_prefix(rest: &str) -> Option<&str> {
    let mut end = 0usize;
    for (idx, c) in rest.char_indices() {
        if c.is_ascii_alphanumeric()
            || matches!(c, '.' | ':' | '/' | '-' | '_' | '%' | '~')
        {
            end = idx + c.len_utf8();
        } else {
            break;
        }
    }

    let candidate = &rest[..end];
    if !candidate.contains(':') {
        return None;
    }
    let address = candidate.split_once('/').map_or(candidate, |(address, _)| address);
    let address = address
        .split_once('%')
        .map_or(address, |(address, _)| address);
    address
        .parse::<std::net::Ipv6Addr>()
        .ok()
        .map(|_| candidate)
}

fn is_reference_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
}

fn at_field_start(tokens: &[Token]) -> bool {
    tokens
        .iter()
        .rev()
        .take_while(|token| token.kind != TokenKind::Newline)
        .all(|token| matches!(token.kind, TokenKind::Whitespace))
}

/// `*Block.field` is a reference; `*` without a dotted path stays an operator.
fn starts_append_field(rest: &str) -> bool {
    starts_prefixed_field(rest, '+')
}

fn starts_removal_field(rest: &str) -> bool {
    starts_prefixed_field(rest, '-')
}

fn starts_prefixed_field(rest: &str, prefix: char) -> bool {
    let mut chars = rest.chars();
    if chars.next() != Some(prefix) {
        return false;
    }
    loop {
        match chars.next() {
            Some(' ' | '\t') => {}
            Some(c) if c.is_alphabetic() || c == '_' => return true,
            _ => return false,
        }
    }
}

fn looks_like_field_reference(rest: &str) -> bool {
    let mut chars = rest.chars();
    if chars.next() != Some('*') {
        return false;
    }

    let mut segment_len = 0usize;
    let mut seen_dot = false;
    for c in chars {
        if is_reference_ident_char(c) {
            segment_len += 1;
        } else if c == '.' {
            if segment_len == 0 {
                return false;
            }
            seen_dot = true;
            segment_len = 0;
        } else {
            break;
        }
    }

    seen_dot && segment_len > 0
}

pub fn is_hash_comment_start(rest: &str) -> bool {
    let Some(after_hash) = rest.strip_prefix('#') else {
        return false;
    };
    if after_hash.starts_with("allow<") || after_hash.starts_with("allow(") {
        return true;
    }
    if matches!(
        after_hash.chars().next(),
        None | Some(' ' | '\t' | '\r' | '\n')
    ) {
        return true;
    }
    !is_hex_color_literal(rest)
}

fn is_hash_comment(rest: &str) -> bool {
    is_hash_comment_start(rest)
}

fn is_slash_comment(char_idx: usize, prefix: &str) -> bool {
    char_idx == 0 || prefix.ends_with(' ') || prefix.ends_with('\t')
}

fn is_hex_color_literal(rest: &str) -> bool {
    let Some(after_hash) = rest.strip_prefix('#') else {
        return false;
    };
    if after_hash.starts_with("allow<") || after_hash.starts_with("allow(") {
        return false;
    }
    let hex_len = after_hash
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .count();
    if hex_len == 0 {
        return false;
    }
    after_hash.chars().nth(hex_len).map_or(true, |c| {
        c.is_whitespace() || c == ',' || c == ']' || c == '}' || c == ')'
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotted_type_after_arrow_is_one_word_token() {
        let tokens = tokenize("ip > ipv4.port 1.1.1.1:27015");
        assert!(
            tokens
                .iter()
                .any(|t| t.kind == TokenKind::Word && t.text == "ipv4.port"),
            "dotted type must stay a single Word token: {tokens:?}"
        );
    }

    #[test]
    fn unbracketed_ipv6_array_elements_are_single_network_tokens() {
        let text = "IP6 > ipv6 [1::1, 1::1:a:d:c, fff::ffff:1.1.1.1, ::1, fe80::1%eth0]\n";
        let tokens = tokenize(text);
        let networks: Vec<&str> = tokens
            .iter()
            .filter(|token| token.kind == TokenKind::Network)
            .map(|token| token.text.as_str())
            .collect();
        assert_eq!(
            networks,
            ["1::1", "1::1:a:d:c", "fff::ffff:1.1.1.1", "::1", "fe80::1%eth0"],
            "unexpected tokens: {tokens:?}"
        );
        assert!(
            !tokens.iter().any(|token| token.kind == TokenKind::Colon),
            "IPv6 colons must not become separate tokens: {tokens:?}"
        );
        let joined: String = tokens.iter().map(|token| token.text.as_str()).collect();
        assert_eq!(joined, text);
    }

    #[test]
    fn bracketed_ipv6_cidr_with_port_is_one_token() {
        for text in ["[2001:db8::]/64:27015", "[2001:db8::1]:27015"] {
            let tokens = tokenize(text);
            assert_eq!(tokens.len(), 1, "expected one token for {text}: {tokens:?}");
            assert_eq!(tokens[0].kind, TokenKind::IpV6);
            assert_eq!(tokens[0].text, text);
        }
    }

    #[test]
    fn bracketed_ipv6_port_array_keeps_array_open_bracket_separate() {
        for text in [
            "IP6_PORT > ipv6.port [ [::1]:8080,  ]\n",
            "IP6_PORT > ipv6.port [[::1]:8080,]\n",
        ] {
            let tokens = tokenize(text);
            let ipv6_tokens: Vec<&Token> = tokens
                .iter()
                .filter(|token| token.kind == TokenKind::IpV6)
                .collect();
            assert_eq!(ipv6_tokens.len(), 1, "unexpected tokens for {text}: {tokens:?}");
            assert_eq!(ipv6_tokens[0].text, "[::1]:8080");
            assert!(
                tokens.iter().any(|token| token.kind == TokenKind::OpenBracket
                    && token.text == "["),
                "array opening bracket must remain separate for {text}: {tokens:?}"
            );
        }
    }

    #[test]
    fn append_field_name_is_one_word_token() {
        for (text, expected_name) in [
            ("+c [2001:db8::1]:443", "+c"),
            ("+ c [2001:db8::1]:443", "+ c"),
            ("+   c [2001:db8::1]:443", "+   c"),
            ("+\t\tc [2001:db8::1]:443", "+\t\tc"),
        ] {
            let tokens = tokenize(text);
            assert_eq!(tokens[0].kind, TokenKind::Word);
            assert_eq!(tokens[0].text, expected_name);
            assert_eq!(tokens[2].kind, TokenKind::IpV6);
        }
    }

    #[test]
    fn removal_field_name_is_one_word_token() {
        for (text, expected_name) in [
            ("-FLOAT [11.1]", "-FLOAT"),
            ("- FLOAT [11.1]", "- FLOAT"),
            ("  -FLOAT [11.1]", "-FLOAT"),
        ] {
            let tokens = tokenize(text);
            let token = tokens
                .iter()
                .find(|token| token.kind == TokenKind::Word)
                .unwrap_or_else(|| panic!("missing removal word token for {text}: {tokens:?}"));
            assert_eq!(token.text, expected_name);
            let joined: String = tokens.iter().map(|token| token.text.as_str()).collect();
            assert_eq!(joined, text);
        }
    }

    #[test]
    fn single_quoted_strings_are_string_literals() {
        let text = "name 'hello world'\n";
        let tokens = tokenize(text);
        assert_eq!(tokens[2].kind, TokenKind::StringLiteral);
        assert_eq!(tokens[2].text, "'hello world'");
        let joined: String = tokens.iter().map(|t| t.text.as_str()).collect();
        assert_eq!(joined, text);
    }

    #[test]
    fn field_hex_colors_are_not_comments() {
        for (text, expected) in [
            ("c #BB1F1F", "#BB1F1F"),
            ("c #FF00", "#FF00"),
            ("c #F00", "#F00"),
            ("c #F00A", "#F00A"),
            ("c #FF0000", "#FF0000"),
            ("c #FF0000FF", "#FF0000FF"),
        ] {
            let tokens = tokenize(text);
            assert!(
                !tokens.iter().any(|t| t.kind == TokenKind::Comment),
                "hex color must not be a comment for {text}: {tokens:?}"
            );
            assert!(
                tokens
                    .iter()
                    .any(|t| t.kind == TokenKind::HexColor && t.text == expected),
                "missing HexColor token for {text}: {tokens:?}"
            );
        }

        for text in ["c 123 # comment", "# standalone comment", "#", "#\tcomment"] {
            let comment_tokens = tokenize(text);
            assert!(
                comment_tokens.iter().any(|t| t.kind == TokenKind::Comment),
                "# with space/tab or at end of line must be a comment for {text}: {comment_tokens:?}"
            );
            assert!(!comment_tokens.iter().any(|t| t.kind == TokenKind::HexColor));
        }

        let directive_tokens = tokenize("#allow<security.ipv4.metadata>");
        assert!(
            directive_tokens
                .iter()
                .any(|t| t.kind == TokenKind::Comment),
            "#allow<...> must remain a directive/comment token: {directive_tokens:?}"
        );
        assert!(
            !directive_tokens
                .iter()
                .any(|t| t.kind == TokenKind::HexColor)
        );
    }

    #[test]
    fn url_scheme_double_slash_is_not_a_comment() {
        let text = "ws_socket > url wss://example.com/socket\n";
        let tokens = tokenize(text);
        assert!(
            !tokens.iter().any(|t| t.kind == TokenKind::Comment),
            "wss:// must not start a comment: {tokens:?}"
        );
        let joined: String = tokens.iter().map(|t| t.text.as_str()).collect();
        assert_eq!(joined, text);
    }

    #[test]
    fn url_with_bracketed_host_keeps_host_brackets_in_url_token() {
        let text = "URL > url [https://[::1]:8080/path, https://example.com]\n";
        let tokens = tokenize(text);
        let urls: Vec<&Token> = tokens
            .iter()
            .filter(|token| token.kind == TokenKind::Url)
            .collect();
        assert_eq!(urls.len(), 2, "unexpected tokens: {tokens:?}");
        assert_eq!(urls[0].text, "https://[::1]:8080/path");
        assert_eq!(urls[1].text, "https://example.com");
        assert_eq!(
            tokens
                .iter()
                .filter(|token| token.kind == TokenKind::CloseBracket)
                .count(),
            1,
            "array close bracket must remain separate: {tokens:?}"
        );
    }

    #[test]
    fn hash_comment_without_space_ignores_arbitrary_text() {
        for text in [
            "#WARNING: Loopback 127.0.0.0/8 (RFC 1122)",
            "x > ipv4 127.0.0.1#WARNING 127.0.0.0/8 [unclosed ( \"quote",
            "#127.0.0.0/8",
        ] {
            let tokens = tokenize(text);
            assert!(
                tokens.iter().any(|t| t.kind == TokenKind::Comment),
                "must be a comment for {text}: {tokens:?}"
            );
        }
    }
}
