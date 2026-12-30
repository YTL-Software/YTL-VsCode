use std::path::Path;

use tower_lsp_server::ls_types::{Position, Range, Uri};

use ytl_core::cst_parser::parse_to_cst;
use ytl_core::lexer::tokenize;
use ytl_core::locales::load_locale;
use ytl_core::syntax::SyntaxNode;

fn uri() -> Uri {
    "file:///tmp/panic_audit.ytl"
        .parse()
        .expect("static URI must be valid")
}

fn positions_for(text: &str) -> Vec<Position> {
    let mut positions = Vec::new();
    for (line_idx, line) in text.lines().enumerate() {
        let mut utf16 = 0u32;
        positions.push(Position {
            line: line_idx as u32,
            character: 0,
        });
        for ch in line.chars() {
            utf16 += ch.len_utf16() as u32;
            positions.push(Position {
                line: line_idx as u32,
                character: utf16,
            });
        }
    }
    if positions.is_empty() {
        positions.push(Position {
            line: 0,
            character: 0,
        });
    }
    positions.push(Position {
        line: 999,
        character: 999,
    });
    positions
}

fn full_range(text: &str) -> Range {
    let line_count = text.lines().count();
    let last_line = text.lines().last().unwrap_or("");
    Range {
        start: Position {
            line: 0,
            character: 0,
        },
        end: Position {
            line: line_count.saturating_sub(1) as u32,
            character: last_line.encode_utf16().count() as u32,
        },
    }
}

fn exercise_handlers(text: &str) {
    let tokens = tokenize(text);
    let cst = SyntaxNode::new_root(parse_to_cst(&tokens));
    let uri = uri();
    let locale = load_locale("en");
    let root: Option<&Path> = None;

    let index = crate::references::ReferenceIndex::build(&cst, text, &uri, root, &locale);
    let range = full_range(text);

    for position in positions_for(text) {
        let _ = crate::completion::get_completions(&cst, position, text, &uri, root, &locale);
        let _ = crate::hover::get_hover(&cst, position, &uri, root, &locale, "en");
        let _ = crate::references::reference_at(&cst, text, position);
        let _ = index.reference_completions(&cst, text, position);
        let _ = crate::code_action::get_code_actions(&cst, text, &uri, position, &locale);
    }

    let _ = crate::inlay_hints::get_inlay_hints(&cst, text, range, &uri, root);
    let _ = crate::semantic_tokens::build_semantic_tokens(text, &cst);
}

#[test]
fn incomplete_and_cyrillic_input_never_panics() {
    let corpus = [
        "port *GameNode_1ю",
        "port *GameNode_1ю\n",
        "port *",
        "port *GameNode_1",
        "c > ",
        "c > ip",
        "c > ipv4 ",
        "c > cidr [",
        "c > cidr [\n",
        "c > cidr [\n    1.1.1.1/2",
        "c > cidr [\n    1.1.1.1/2\n",
        "c > cidr [\n    1.1.1.1/2\n]",
        "c > ipv4 [\n    1.1.1.1,\n",
        "c > ipv4 [1.1.1.1,",
        "Server:\n    c > ipv4 [\n        1.1.1.1\n",
        "поле > ipv4 1.1.1.1\n",
        "юникод 😀 > ipv4 [\n    1.1.1.1\n]\n",
        "/* юникод */\nc > ipv4 [1.1.1.1]\n",
        "# юникод\nport *GameNode_1ю\n",
        "port *GameNode_1ю😀\r\nc > cidr [\r\n 1.1.1.1/2\r\n]\r\n",
        "Server {Base}:\n    port *GameNode_1ю\n",
        "c > regex y'^[a-z]+$'\n",
        "c > regex y'ю+$'\n",
        "c > regex y'^ю*$'\n",
        "c > url https://example.com/ю\n",
        "c > email ю@example.com\n",
        "c > port [22, 8080, 8443]\n",
    ];

    for text in corpus {
        exercise_handlers(text);
    }
}

#[test]
fn include_path_with_spaces_is_one_string_semantic_token() {
    let path = "ytl://E:/Game/Diablo II/BlizzardError/2026-12-01 11.00.21/";
    let text = format!("Include {path}\n");
    let tokens = tokenize(&text);
    let cst = SyntaxNode::new_root(parse_to_cst(&tokens));
    let semantic = crate::semantic_tokens::build_semantic_tokens(&text, &cst);
    let expected_len = path.encode_utf16().count() as u32;

    assert!(
        semantic
            .iter()
            .any(|token| token.token_type == 3 && token.length == expected_len),
        "path must be a single STRING semantic token"
    );
}

#[test]
fn truncations_and_unicode_insertions_never_panic() {
    let base = "port *GameNode_1ю\nc > cidr [\n    1.1.1.1/2\n]\n";

    for (idx, _) in base.char_indices() {
        exercise_handlers(&base[..idx]);
    }

    let mut boundaries: Vec<usize> = base.char_indices().map(|(idx, _)| idx).collect();
    boundaries.push(base.len());

    for boundary in boundaries {
        for ch in [
            'ю', '😀', '>', '[', ']', '*', '"', '\'', '#', '\\', '\n', '\r',
        ] {
            let mut mutated = String::with_capacity(base.len() + ch.len_utf8());
            mutated.push_str(&base[..boundary]);
            mutated.push(ch);
            mutated.push_str(&base[boundary..]);
            exercise_handlers(&mutated);
        }
    }
}
