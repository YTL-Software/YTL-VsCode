//! Tests for typed arrays written after the strict type operator:
//!
//! ```text
//! c > ipv4 [
//!     1.1.1.1, 2.2.2.2
//!
//! ]
//! ```

use tower_lsp_server::ls_types::{Diagnostic, DiagnosticSeverity, Uri};

use ytl_core::cst_parser::parse_to_cst;
use ytl_core::cst_validator::validate;
use ytl_core::lexer::tokenize;
use ytl_core::locales::{Locale, load_locale};
use ytl_core::syntax::SyntaxNode;

fn locale() -> Locale {
    load_locale("en")
}

fn test_uri() -> Uri {
    "file:///ytl-core/tests/typed_arrays.ytl"
        .parse()
        .expect("static file URI must be valid")
}

fn parse(text: &str) -> SyntaxNode {
    SyntaxNode::new_root(parse_to_cst(&tokenize(text)))
}

fn diagnostics(text: &str) -> Vec<Diagnostic> {
    validate(&parse(text), text, &test_uri(), None, &locale())
}

fn errors(text: &str) -> Vec<Diagnostic> {
    diagnostics(text)
        .into_iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::ERROR))
        .collect()
}

fn error_messages(errors: &[Diagnostic]) -> Vec<&str> {
    errors.iter().map(|diag| diag.message.as_str()).collect()
}

#[test]
fn multiline_ipv4_array_is_valid_and_lossless() {
    let text = "c > ipv4 [\n    1.1.1.1, 2.2.2.2\n\n]\n";
    let cst = parse(text);
    assert_eq!(
        cst.text().to_string(),
        text,
        "CST must preserve every byte of a multiline array"
    );

    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "expected no errors, got: {:#?}",
        error_messages(&errors)
    );
}

#[test]
fn url_array_ending_directly_before_closing_bracket_is_valid() {
    let text = "Server:\n    URL > url [https://example.com, https://test.test, https://C]\n";
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "expected no errors, got: {:#?}",
        error_messages(&errors)
    );
}

#[test]
fn ipv6_port_array_accepts_bracketed_addresses() {
    for text in [
        "IP6_PORT > ipv6.port [ [::1]:8080,  ]\n",
        "IP6_PORT > ipv6.port [[::1]:8080,]\n",
        "IP6_PORT > ipv6.port [\n    [2001:db8::1]:8080,\n]\n",
    ] {
        let errors = errors(text);
        assert!(
            errors.is_empty(),
            "expected no errors for {text:?}, got: {:#?}",
            error_messages(&errors)
        );
    }
}

#[test]
fn array_elements_can_be_separated_by_newlines_and_trailing_comma() {
    let text = "c > ipv4 [\n  1.1.1.1\n  2.2.2.2,\n  3.3.3.3,\n]\n";
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "expected no errors, got: {:#?}",
        error_messages(&errors)
    );
}

#[test]
fn array_survives_arbitrary_indentation_and_blank_lines() {
    let text = "c > ipv4 [\n\n\t  1.1.1.1,\n\n        2.2.2.2\n\n      ]\n";
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "expected no errors, got: {:#?}",
        error_messages(&errors)
    );
}

#[test]
fn invalid_array_element_is_reported_on_that_element() {
    let text = "c > ipv4 [\n    1.1.1.1,\n    999.1.1.1,\n    2.2.2.2\n]\n";
    let errors = errors(text);
    assert_eq!(
        errors.len(),
        1,
        "only the broken element must be reported, got: {:#?}",
        error_messages(&errors)
    );

    let range = errors[0].range;
    assert_eq!(range.start.line, 2, "diagnostic must point at line 3");
    assert_eq!(
        range.start.character, 4,
        "diagnostic must start at the element"
    );
    assert_eq!(
        range.end.character,
        4 + "999.1.1.1".len() as u32,
        "diagnostic must cover exactly the broken element"
    );
}

#[test]
fn several_invalid_elements_are_each_reported() {
    let text = "c > ipv4 [\n    999.1.1.1,\n    1.1.1.1,\n    300.1.1.1\n]\n";
    let errors = errors(text);
    assert_eq!(errors.len(), 2, "{:#?}", error_messages(&errors));
    let lines: Vec<u32> = errors.iter().map(|diag| diag.range.start.line).collect();
    assert!(lines.contains(&1) && lines.contains(&3), "lines: {lines:?}");
}

#[test]
fn single_line_typed_array_is_supported() {
    let text = "c > ipv4 [1.1.1.1, 2.2.2.2]\n";
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "expected no errors, got: {:#?}",
        error_messages(&errors)
    );
}

#[test]
fn typed_array_works_inside_a_block() {
    let text = "Server:\n    c > ipv4 [\n        1.1.1.1,\n        2.2.2.2\n    ]\n";
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "expected no errors, got: {:#?}",
        error_messages(&errors)
    );
}

#[test]
fn other_strict_types_are_validated_per_element() {
    let cases = [
        ("mac", "00:11:22:33:44:55", "00:11:22:33:44:5Z"),
        ("uuid", "550e8400-e29b-41d4-a716-446655440000", "not-a-uuid"),
        ("cidr", "192.168.1.0/24", "192.168.1.0/99"),
        ("port", "8080", "99999"),
        ("email", "user@example.com", "user@@example.com"),
        ("url", "https://example.com/path", "example.com"),
        ("ipv6", "2001:db8::1", "zzzz::1"),
    ];

    for (type_name, valid, invalid) in cases {
        let text = format!("field > {type_name} [\n    {valid},\n    {invalid}\n]\n");
        let errors = errors(&text);
        assert_eq!(
            errors.len(),
            1,
            "type {type_name} must report exactly the invalid element, got: {:#?}",
            error_messages(&errors)
        );
        assert_eq!(
            errors[0].range.start.line, 2,
            "type {type_name} diagnostic must point at the invalid element"
        );
    }
}

#[test]
fn unknown_type_in_array_is_reported() {
    let text = "c > mystery [\n    1.1.1.1\n]\n";
    let errors = errors(text);
    assert_eq!(errors.len(), 1, "{:#?}", error_messages(&errors));
    assert!(errors[0].message.contains("unknown type"));
}

#[test]
fn wide_cidr_element_emits_security_warning_with_element_range() {
    let text = "c > cidr [\n    1.1.1.1/2\n]\n";
    let warnings: Vec<Diagnostic> = diagnostics(text)
        .into_iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::WARNING))
        .collect();

    assert_eq!(
        warnings.len(),
        1,
        "expected one security warning: {warnings:#?}"
    );
    assert!(
        warnings[0].message.contains("RFC 4632"),
        "unexpected warning: {}",
        warnings[0].message
    );

    let range = warnings[0].range;
    assert_eq!(
        range.start.line, 1,
        "warning must point at the element line"
    );
    assert_eq!(range.start.character, 4);
    assert_eq!(
        range.end.character,
        4 + "1.1.1.1/2".len() as u32,
        "warning must cover exactly the problematic element"
    );
}

#[test]
fn single_line_cidr_array_element_emits_security_warning() {
    let text = "c > cidr [ 1.1.1.1/2 ]\n";
    let warnings: Vec<Diagnostic> = diagnostics(text)
        .into_iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::WARNING))
        .collect();

    assert_eq!(
        warnings.len(),
        1,
        "expected one security warning: {warnings:#?}"
    );
    assert!(warnings[0].message.contains("RFC 4632"));
    assert_eq!(warnings[0].range.start.line, 0);
    assert_eq!(warnings[0].range.start.character, 11);
    assert_eq!(
        warnings[0].range.end.character,
        11 + "1.1.1.1/2".len() as u32
    );
}

#[test]
fn security_warnings_are_bound_to_their_own_array_elements() {
    let text = "c > port [\n    8080,\n    22,\n    8443\n]\n";
    let warnings: Vec<Diagnostic> = diagnostics(text)
        .into_iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::WARNING))
        .collect();

    assert_eq!(
        warnings.len(),
        1,
        "expected one security warning: {warnings:#?}"
    );
    assert_eq!(warnings[0].range.start.line, 2);
    assert_eq!(warnings[0].range.start.character, 4);
    assert_eq!(warnings[0].range.end.character, 4 + "22".len() as u32);
}

#[test]
fn angle_allow_directive_suppresses_security_warnings() {
    let text = "#allow<security.cidr>\nc > cidr [\n    1.1.1.1/2\n]\n";
    let warnings: Vec<Diagnostic> = diagnostics(text)
        .into_iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::WARNING))
        .collect();

    assert!(
        warnings.is_empty(),
        "angle #allow directive must suppress security warnings: {warnings:#?}"
    );
}

#[test]
fn field_names_and_plain_values_do_not_trigger_implicit_type_validation() {
    let text = "mac 00:11:22:33:44:5Z\nip 999.1.1.1\nuuid not-a-uuid\nsubnet 192.168.1.0/99\n";
    let errors = errors(text);

    assert!(
        errors.is_empty(),
        "types must only be inferred from an explicit > operator, got: {:#?}",
        error_messages(&errors)
    );
}

#[test]
fn inline_hash_comment_after_typed_value_is_not_part_of_value() {
    let text = "class_e_start > ipv4 240.0.0.1            # LOW WARNING: Reserved Class E 240.0.0.0/4 (RFC 1112)\n";
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "inline comment must not be validated as part of the value: {:#?}",
        error_messages(&errors)
    );
    let cst = parse(text);
    assert_eq!(
        cst.text().to_string(),
        text,
        "CST must preserve the inline comment"
    );
}

#[test]
fn comments_ignore_arbitrary_invalid_text() {
    let text = "# WARNING: Loopback 127.0.0.0/8 (RFC 1122) [unclosed ( \"quote y'broken\n#WARNING 999.999.999.999 {{ ] } }\nloopback_ok > ipv4 127.0.0.1# WARNING: Loopback 127.0.0.0/8 [ ( \"quote\n";
    let diagnostics = diagnostics(text);
    assert!(
        diagnostics.is_empty(),
        "comments must never produce diagnostics: {diagnostics:#?}"
    );
}

#[test]
fn inline_comment_warning_range_points_to_value_not_comment() {
    let text = "loopback_edge > ipv4 127.0.0.0 # WARNING: Loopback 127.0.0.0/8 (RFC 1122)\n";
    let value_col = text.find("127.0.0.0").unwrap() as u32;
    let diagnostics = diagnostics(text);
    let warning = diagnostics
        .iter()
        .find(|diag| diag.severity == Some(DiagnosticSeverity::WARNING))
        .unwrap_or_else(|| panic!("expected loopback boundary warning: {diagnostics:#?}"));
    assert_eq!(warning.range.start.line, 0);
    assert_eq!(
        warning.range.start.character, value_col,
        "warning must point to the value, not the inline comment: {warning:#?}"
    );
}
