//! Tests for `*Block.field` value references: lexing, lossless CST, forward and
//! backward resolution, type inheritance, chains, cycles and localized errors.

use tower_lsp_server::ls_types::{Diagnostic, DiagnosticSeverity, Uri};

use ytl_core::cst_parser::parse_to_cst;
use ytl_core::cst_validator::validate;
use ytl_core::lexer::{TokenKind, tokenize};
use ytl_core::locales::{Locale, load_locale};
use ytl_core::syntax::{SyntaxNode, YtlKind};

fn locale() -> Locale {
    load_locale("en")
}

fn test_uri() -> Uri {
    "file:///ytl-core/tests/reference_resolution.ytl"
        .parse()
        .expect("static file URI must be valid")
}

fn parse(text: &str) -> SyntaxNode {
    SyntaxNode::new_root(parse_to_cst(&tokenize(text)))
}

fn errors(text: &str, locale: &Locale) -> Vec<String> {
    let cst = parse(text);
    validate(&cst, text, &test_uri(), None, locale)
        .into_iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::ERROR))
        .map(|diag| diag.message)
        .collect()
}

fn assert_no_errors(text: &str) -> Vec<Diagnostic> {
    let locale = locale();
    let cst = parse(text);
    let diagnostics = validate(&cst, text, &test_uri(), None, &locale);
    let errors: Vec<_> = diagnostics
        .iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::ERROR))
        .collect();
    assert!(
        errors.is_empty(),
        "expected no errors, got: {:#?}",
        errors.iter().map(|diag| &diag.message).collect::<Vec<_>>()
    );
    diagnostics
}

fn assert_error_contains(text: &str, needles: &[&str]) {
    let messages = errors(text, &locale());
    assert!(
        messages
            .iter()
            .any(|message| needles.iter().all(|needle| message.contains(needle))),
        "expected an error containing {needles:?}, got: {messages:#?}"
    );
}

#[test]
fn lexer_distinguishes_reference_from_multiplication() {
    let text = "value 2 * 3\nother *MasterServer.ip\n";
    let tokens = tokenize(text);
    let joined: String = tokens.iter().map(|token| token.text.as_str()).collect();
    assert_eq!(joined, text, "lexer must stay lossless");

    let references: Vec<_> = tokens
        .iter()
        .filter(|token| token.kind == TokenKind::Reference)
        .map(|token| token.text.as_str())
        .collect();
    assert_eq!(references, vec!["*MasterServer.ip"]);

    let operators = tokens
        .iter()
        .filter(|token| token.kind == TokenKind::Operator)
        .count();
    assert!(operators >= 1, "plain '*' must remain an operator");
}

#[test]
fn parser_emits_reference_tokens_and_preserves_bytes() {
    let text = "MasterServer:\n    ip > IPv4 93.184.216.34\n\nClient:\n    a *MasterServer.ip\n    b > IPv4 *MasterServer.ip\n";
    let cst = parse(text);
    assert_eq!(cst.text().to_string(), text, "CST must be lossless");

    let references: Vec<String> = cst
        .descendants_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::Reference)
        .map(|token| token.text().trim().to_string())
        .collect();
    assert_eq!(references, vec!["*MasterServer.ip"]);

    let typed_values: Vec<String> = cst
        .descendants_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(|token| token.kind() == YtlKind::FieldValue)
        .map(|token| token.text().trim().to_string())
        .collect();
    assert!(
        typed_values
            .iter()
            .any(|value| value == "> IPv4 *MasterServer.ip"),
        "typed reference must stay in the combined FieldValue: {typed_values:#?}"
    );
}

#[test]
fn untyped_reference_resolves_and_inherits_type() {
    let text =
        "MasterServer:\n    ip > IPv4 93.184.216.34\n\nClient:\n    connect_ip *MasterServer.ip\n";
    assert_no_errors(text);
}

#[test]
fn forward_and_backward_references_resolve() {
    let text = "Alpha:\n    ip > IPv4 93.184.216.34\n\nBeta:\n    ip *Gamma.ip\n\nGamma:\n    ip *Alpha.ip\n\nClient:\n    a *Beta.ip\n    b *Alpha.ip\n";
    assert_no_errors(text);
}

#[test]
fn references_can_target_const_fields() {
    let text = "Root:\n    Const port 8080\n\nClient:\n    connect_port *Root.port\n";
    assert_no_errors(text);
}

#[test]
fn typed_const_declaration_is_not_a_const_modification() {
    let text = "Root:\n    Const port > port 2392\n\nClient:\n    connect_port *Root.port\n";
    let cst = parse(text);
    assert_eq!(cst.text().to_string(), text, "CST must be lossless");
    let const_values: Vec<String> = cst
        .descendants()
        .filter(|node| node.kind() == YtlKind::ConstKeyword)
        .flat_map(|node| {
            node.children_with_tokens()
                .filter_map(|element| element.into_token())
                .filter(|token| token.kind() == YtlKind::FieldValue)
                .map(|token| token.text().trim().to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(const_values, vec!["> port 2392"]);
    assert_no_errors(text);
}

#[test]
fn typed_const_values_are_validated_like_fields() {
    assert_error_contains(
        "Const port > port 333333333333333333333333333\n",
        &["Port: out of range"],
    );
    assert_error_contains("Const ip > ipv4 999.1.1.1\n", &["IPv4: octet out of range"]);
    assert_error_contains(
        "Const ip > ipv6 2001:db8:::1\n",
        &["IPv6: too many consecutive colons"],
    );
    assert_error_contains("Const mac > mac zz:11:22:33:44:55\n", &["MAC"]);

    let valid = concat!(
        "Const port > port 2392\n",
        "Const ip > ipv4 1.1.1.1\n",
        "Const ip6 > ipv6 2001:db8::1\n",
        "Const mac > mac 00:11:22:33:44:55\n",
    );
    assert_no_errors(valid);
}

#[test]
fn nested_block_paths_resolve() {
    let text = "Zone:\n    Node:\n        ip > IPv4 93.184.216.34\n\nClient:\n    connect_ip *Zone.Node.ip\n";
    assert_no_errors(text);
}

#[test]
fn reference_chains_resolve() {
    let text = "A:\n    ip > IPv4 93.184.216.34\n\nB:\n    ip *A.ip\n\nC:\n    ip > IPv4 *B.ip\n\nClient:\n    connect_ip > IPv4 *C.ip\n";
    assert_no_errors(text);
}

#[test]
fn missing_block_and_field_are_reported() {
    let text = "MasterServer:\n    ip > IPv4 93.184.216.34\n\nClient:\n    a *Missing.ip\n    b *MasterServer.nope\n";
    assert_error_contains(text, &["Reference: block not found", "Missing"]);
    assert_error_contains(
        text,
        &["Reference: field not found", "MasterServer", "nope"],
    );
}

#[test]
fn explicit_type_mismatch_is_reported() {
    let text = "MasterServer:\n    ip > IPv4 93.184.216.34\n\nClient:\n    connect_ip > Port *MasterServer.ip\n";
    assert_error_contains(
        text,
        &[
            "Reference: type mismatch",
            "Client.connect_ip",
            "Port",
            "IPv4",
        ],
    );
}

#[test]
fn chain_type_mismatch_is_reported() {
    let text = "A:\n    ip > IPv4 93.184.216.34\n\nB:\n    ip > Port *A.ip\n\nClient:\n    connect_ip *B.ip\n";
    assert_error_contains(
        text,
        &["Reference: chain type mismatch", "B.ip", "Port", "IPv4"],
    );
}

#[test]
fn cycles_are_reported_without_overflow() {
    let text = "A:\n    ip *B.ip\n\nB:\n    ip *A.ip\n\nClient:\n    connect_ip *A.ip\n";
    assert_error_contains(text, &["Reference: cycle detected", "A.ip", "B.ip"]);
}

#[test]
fn invalid_reference_syntax_is_reported() {
    let text = "Client:\n    a *MasterServer\n    b *MasterServer..ip\n";
    assert_error_contains(
        text,
        &["Reference: invalid syntax", "Client.a", "MasterServer"],
    );
    assert_error_contains(
        text,
        &["Reference: invalid syntax", "Client.b", "MasterServer"],
    );
}

#[test]
fn resolved_values_still_run_through_validators() {
    let text =
        "MasterServer:\n    ip > IPv4 999.1.1.1\n\nClient:\n    connect_ip *MasterServer.ip\n";
    assert_error_contains(
        text,
        &[
            "IPv4: octet out of range",
            "Resolved from Client.connect_ip -> *MasterServer.ip",
        ],
    );
}

#[test]
fn resolved_reference_security_warning_range_covers_only_the_reference_token() {
    let text = "ArraysAndReferences:\n    nested_reference_block:\n        deep_field > port 22\n        deep_alias *ArraysAndReferences.nested_reference_block.deep_field\n";
    let cst = parse(text);
    let diagnostics = validate(&cst, text, &test_uri(), None, &locale());
    let warnings: Vec<_> = diagnostics
        .iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::WARNING))
        .collect();

    let declaration_warning = warnings
        .iter()
        .find(|diag| diag.range.start.line == 2)
        .unwrap_or_else(|| panic!("missing declaration warning: {diagnostics:#?}"));
    assert_eq!(
        (
            declaration_warning.range.start.character,
            declaration_warning.range.end.character
        ),
        (26, 28),
        "declaration warning must cover exactly `22`: {declaration_warning:#?}"
    );

    let reference_line = text.lines().nth(3).expect("reference line");
    let reference = "*ArraysAndReferences.nested_reference_block.deep_field";
    let expected_start = reference_line.find(reference).expect("reference in line");
    let expected_end = expected_start + reference.encode_utf16().count();
    assert_eq!(
        expected_start, 19,
        "reference must start after indentation and key"
    );
    assert_eq!(expected_end, 73, "reference end column");

    let reference_warning = warnings
        .iter()
        .find(|diag| diag.range.start.line == 3)
        .unwrap_or_else(|| panic!("missing reference warning: {diagnostics:#?}"));
    assert_eq!(
        (
            reference_warning.range.start.character,
            reference_warning.range.end.character
        ),
        (expected_start as u32, expected_end as u32),
        "reference warning must cover exactly `{reference}`: {reference_warning:#?}"
    );
}

#[test]
fn maximum_depth_is_enforced() {
    let mut text = String::new();
    for i in 0..=34 {
        text.push_str(&format!("A{i}:\n"));
        if i == 34 {
            text.push_str("    ip > IPv4 93.184.216.34\n");
        } else {
            text.push_str(&format!("    ip *A{}.ip\n", i + 1));
        }
        text.push('\n');
    }
    text.push_str("Client:\n    connect_ip *A0.ip\n");

    assert_error_contains(
        &text,
        &["Reference: depth limit exceeded", "Client.connect_ip", "32"],
    );
}
