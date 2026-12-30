use tower_lsp_server::ls_types::{DiagnosticSeverity, Uri};

use ytl_core::cst_parser::parse_to_cst;
use ytl_core::cst_validator::validate;
use ytl_core::lexer::tokenize;
use ytl_core::locales::load_locale;
use ytl_core::syntax::SyntaxNode;

fn uri() -> Uri {
    "file:///ytl-core/tests/panic_audit.ytl"
        .parse()
        .expect("static URI must be valid")
}

fn run_pipeline(text: &str) -> Vec<tower_lsp_server::ls_types::Diagnostic> {
    let tokens = tokenize(text);
    let cst = SyntaxNode::new_root(parse_to_cst(&tokens));
    assert_eq!(
        cst.text().to_string(),
        text,
        "parser must stay lossless for input {text:?}"
    );
    validate(&cst, text, &uri(), None, &load_locale("en"))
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
        let _ = run_pipeline(text);
    }
}

#[test]
fn truncations_and_unicode_insertions_never_panic() {
    let base = "port *GameNode_1ю\nc > cidr [\n    1.1.1.1/2\n]\n";

    for (idx, _) in base.char_indices() {
        let _ = run_pipeline(&base[..idx]);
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
            let _ = run_pipeline(&mutated);
        }
    }
}

#[test]
fn wide_cidr_array_still_reports_security_warning() {
    let text = "c > cidr [\n    1.1.1.1/2\n]\n";
    let warnings: Vec<_> = run_pipeline(text)
        .into_iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::WARNING))
        .collect();

    assert_eq!(
        warnings.len(),
        1,
        "expected a security warning: {warnings:#?}"
    );
    assert!(warnings[0].message.contains("RFC 4632"));
    assert_eq!(warnings[0].range.start.line, 1);
}
