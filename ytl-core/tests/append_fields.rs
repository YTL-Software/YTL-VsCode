use tower_lsp_server::ls_types::{Diagnostic, DiagnosticSeverity, Uri};

use ytl_core::cst_parser::parse_to_cst;
use ytl_core::cst_validator::validate;
use ytl_core::export::json::to_json_string;
use ytl_core::export::yaml::to_yaml_string;
use ytl_core::lexer::tokenize;
use ytl_core::locales::{Locale, load_locale};
use ytl_core::model::ResolvedValue;
use ytl_core::resolver::resolve;
use ytl_core::syntax::SyntaxNode;

fn locale() -> Locale {
    load_locale("en")
}

fn test_uri() -> Uri {
    "file:///ytl-core/tests/append_fields.ytl"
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

fn messages(errors: &[Diagnostic]) -> Vec<&str> {
    errors.iter().map(|diag| diag.message.as_str()).collect()
}

#[test]
fn valid_append_inherits_declared_type() {
    let text = "c > ipv6.port [2001:db8:85a3::8a2e:370:7334]:8080\n+c [2001:db8::1]:443\n";
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "unexpected errors: {:#?}",
        messages(&errors)
    );
}

#[test]
fn invalid_append_value_is_validated_with_declared_type() {
    let text = "c > ipv6.port [2001:db8::1]:8080\n+c 1.1.1.121122112122112\n";
    let errors = errors(text);
    assert_eq!(
        errors.len(),
        1,
        "unexpected errors: {:#?}",
        messages(&errors)
    );
    assert_eq!(errors[0].range.start.line, 1);
    assert!(
        errors[0].message.contains("IPv6 with port"),
        "{}",
        errors[0].message
    );
}

#[test]
fn append_ipv6_port_reports_invalid_ipv6_instead_of_whitespace() {
    for line in [
        "+c [1.1.1.1]:8080",
        "+c   [1.1.1.1]:8080   ",
        "+ c [1.1.1.1]:8080",
    ] {
        let text = format!("c > ipv6.port [2001:db8::1]:8080\n{line}\n");
        let errors = errors(&text);
        assert_eq!(
            errors.len(),
            1,
            "unexpected errors for {line:?}: {:#?}",
            messages(&errors)
        );
        let message = &errors[0].message;
        assert!(
            message.contains("expected IPv6 address"),
            "unexpected diagnostic for {line:?}: {message}"
        );
        assert!(
            !message.contains("whitespace not allowed"),
            "whitespace diagnostic must not fire for {line:?}: {message}"
        );
        assert_eq!(errors[0].range.start.line, 1);
    }
}

#[test]
fn append_ipv6_port_reports_whitespace_inside_value() {
    let text = "c > ipv6.port [2001:db8::1]:8080\n+c [2001:db8:: 1]:8080\n";
    let errors = errors(text);
    assert_eq!(
        errors.len(),
        1,
        "unexpected errors: {:#?}",
        messages(&errors)
    );
    assert!(
        errors[0].message.contains("whitespace not allowed"),
        "{}",
        errors[0].message
    );
}

#[test]
fn spaced_append_marker_is_valid() {
    for line in [
        "+ c [2001:db8::1]:443",
        "+   c [2001:db8::1]:443",
        "+\t\tc [2001:db8::1]:443",
    ] {
        let text = format!("c > ipv6.port [2001:db8::1]:8080\n{line}\n");
        let errors = errors(&text);
        assert!(
            errors.is_empty(),
            "unexpected errors for {line:?}: {:#?}",
            messages(&errors)
        );
    }
}

#[test]
fn explicit_type_on_append_is_rejected() {
    let text = "c > ipv6.port [2001:db8::1]:8080\n+c > ipv6.port [2001:db8::2]:443\n";
    let errors = errors(text);
    assert_eq!(
        errors.len(),
        1,
        "unexpected errors: {:#?}",
        messages(&errors)
    );
    assert!(
        errors[0].message.contains("type is not allowed"),
        "{}",
        errors[0].message
    );
}

#[test]
fn append_without_declaration_is_rejected() {
    let text = "+c [2001:db8::1]:443\n";
    let errors = errors(text);
    assert_eq!(
        errors.len(),
        1,
        "unexpected errors: {:#?}",
        messages(&errors)
    );
    assert!(
        errors[0].message.contains("no declaration"),
        "{}",
        errors[0].message
    );
}

#[test]
fn append_to_untyped_declaration_is_rejected() {
    let text = "c 2001:db8::1\n+c 2001:db8::2\n";
    let errors = errors(text);
    assert_eq!(
        errors.len(),
        1,
        "unexpected errors: {:#?}",
        messages(&errors)
    );
    assert!(
        errors[0].message.contains("no explicit type"),
        "{}",
        errors[0].message
    );
}

#[test]
fn append_inside_block_inherits_sibling_type() {
    let text = "Server:\n    c > ipv6.port [2001:db8::1]:8080\n    +c [2001:db8::2]:443\n";
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "unexpected errors: {:#?}",
        messages(&errors)
    );
}

#[test]
fn append_does_not_cross_block_scope() {
    let text = "A:\n    c > ipv6.port [2001:db8::1]:8080\nB:\n    +c [2001:db8::2]:443\n";
    let errors = errors(text);
    assert_eq!(
        errors.len(),
        1,
        "unexpected errors: {:#?}",
        messages(&errors)
    );
    assert_eq!(errors[0].range.start.line, 3);
}

#[test]
fn array_mutations_append_and_remove_elements() {
    let text = concat!(
        "Merge:\n",
        "    INT [1, 24, 366, 54]\n",
        "    FLOAT [23.21, 324.2, 11.1]\n",
        "    +INT [3]\n",
        "    -FLOAT [11.1]\n",
    );
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "unexpected errors: {:#?}",
        messages(&errors)
    );

    let document = resolve(&parse(text), None).unwrap_or_else(|err| panic!("{err:#?}"));
    let merge = document.root["Merge"].as_block().unwrap();
    assert_eq!(
        merge["INT"].value,
        ResolvedValue::Array(vec![
            ResolvedValue::Integer(1),
            ResolvedValue::Integer(24),
            ResolvedValue::Integer(366),
            ResolvedValue::Integer(54),
            ResolvedValue::Integer(3),
        ])
    );
    assert_eq!(
        merge["FLOAT"].value,
        ResolvedValue::Array(vec![
            ResolvedValue::Float(23.21),
            ResolvedValue::Float(324.2),
        ])
    );
}

#[test]
fn removal_requires_an_array_declaration() {
    let text = "Server:\n    port > port 8080\n    -port [8080]\n";
    let errors = errors(text);
    assert_eq!(errors.len(), 1, "unexpected errors: {:#?}", messages(&errors));
    assert!(errors[0].message.contains("must be an array"));
}

#[test]
fn removal_that_empties_array_is_rejected() {
    let text = concat!(
        "Merge:\n",
        "    FLOAT [23.21, 324.2, 11.1]\n",
        "    -FLOAT [11.1, 324.2, 23.21]\n",
    );
    let errors = errors(text);
    assert_eq!(errors.len(), 1, "unexpected errors: {:#?}", messages(&errors));
    assert_eq!(errors[0].range.start.line, 2);
    assert!(
        errors[0].message.contains("at least one element must remain"),
        "{}",
        errors[0].message
    );

    let resolved = resolve(&parse(text), None);
    assert!(resolved.is_err(), "removing every element must fail resolution");
}

#[test]
fn cumulative_removals_cannot_empty_array() {
    let text = concat!(
        "Merge:\n",
        "    FLOAT [23.21, 324.2, 11.1]\n",
        "    -FLOAT [11.1]\n",
        "    -FLOAT [23.21, 324.2]\n",
    );
    let errors = errors(text);
    assert_eq!(errors.len(), 1, "unexpected errors: {:#?}", messages(&errors));
    assert_eq!(errors[0].range.start.line, 3);
    assert!(errors[0].message.contains("leave the array empty"));
}

#[test]
fn removal_can_leave_one_element() {
    let text = concat!(
        "Merge:\n",
        "    FLOAT [23.21, 324.2, 11.1]\n",
        "    -FLOAT [11.1, 324.2]\n",
    );
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "unexpected errors: {:#?}",
        messages(&errors)
    );
}

#[test]
fn realm_array_mutations_overlay_base_arrays() {
    let text = concat!(
        "Boss:\n",
        "    INT [1, 24, 366, 54]\n",
        "    FLOAT [23.21, 324.2, 11.1]\n",
        "    Realm \"Hard\":\n",
        "        +INT [3, 2, 14]\n",
        "        -FLOAT [11.1, 23.21]\n",
    );
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "unexpected errors: {:#?}",
        messages(&errors)
    );

    let document =
        resolve(&parse(text), Some("Hard")).unwrap_or_else(|err| panic!("{err:#?}"));
    let boss = document.root["Boss"].as_block().unwrap();
    assert_eq!(
        boss["INT"].value,
        ResolvedValue::Array(vec![
            ResolvedValue::Integer(1),
            ResolvedValue::Integer(24),
            ResolvedValue::Integer(366),
            ResolvedValue::Integer(54),
            ResolvedValue::Integer(3),
            ResolvedValue::Integer(2),
            ResolvedValue::Integer(14),
        ])
    );
    assert_eq!(
        boss["FLOAT"].value,
        ResolvedValue::Array(vec![ResolvedValue::Float(324.2)])
    );
}

#[test]
fn realm_mutations_do_not_leak_into_inheriting_blocks() {
    let text = concat!(
        "Merge:\n",
        "    INT [1, 24, 366, 54]\n",
        "    FLOAT [23.21, 324.2, 11.1]\n",
        "    TEST_INT [2, 1, 765]\n",
        "    Realm \"C\":\n",
        "        +INT [3, 2, 14, 12]\n",
        "        -FLOAT [11.1]\n",
        "MergeTEST{Merge}:\n",
        "    +TEST_INT [3, 2, 1]\n",
        "    +FLOAT [3.2, 3.4]\n",
    );

    let document =
        resolve(&parse(text), Some("C")).unwrap_or_else(|err| panic!("{err:#?}"));
    let merge = document.root["Merge"].as_block().unwrap();
    assert_eq!(
        merge["INT"].value,
        ResolvedValue::Array(vec![
            ResolvedValue::Integer(1),
            ResolvedValue::Integer(24),
            ResolvedValue::Integer(366),
            ResolvedValue::Integer(54),
            ResolvedValue::Integer(3),
            ResolvedValue::Integer(2),
            ResolvedValue::Integer(14),
            ResolvedValue::Integer(12),
        ])
    );
    assert_eq!(
        merge["FLOAT"].value,
        ResolvedValue::Array(vec![
            ResolvedValue::Float(23.21),
            ResolvedValue::Float(324.2),
        ])
    );

    let merge_test = document.root["MergeTEST"].as_block().unwrap();
    assert_eq!(
        merge_test["INT"].value,
        ResolvedValue::Array(vec![
            ResolvedValue::Integer(1),
            ResolvedValue::Integer(24),
            ResolvedValue::Integer(366),
            ResolvedValue::Integer(54),
        ])
    );
    assert_eq!(
        merge_test["FLOAT"].value,
        ResolvedValue::Array(vec![
            ResolvedValue::Float(23.21),
            ResolvedValue::Float(324.2),
            ResolvedValue::Float(11.1),
            ResolvedValue::Float(3.2),
            ResolvedValue::Float(3.4),
        ])
    );
    assert_eq!(
        merge_test["TEST_INT"].value,
        ResolvedValue::Array(vec![
            ResolvedValue::Integer(2),
            ResolvedValue::Integer(1),
            ResolvedValue::Integer(765),
            ResolvedValue::Integer(3),
            ResolvedValue::Integer(2),
            ResolvedValue::Integer(1),
        ])
    );
}

#[test]
fn realm_removal_that_empties_array_is_rejected() {
    let text = concat!(
        "Boss:\n",
        "    FLOAT [23.21, 324.2, 11.1]\n",
        "    Realm \"Hard\":\n",
        "        -FLOAT [23.21, 324.2, 11.1]\n",
    );
    let errors = errors(text);
    assert_eq!(errors.len(), 1, "unexpected errors: {:#?}", messages(&errors));
    assert_eq!(errors[0].range.start.line, 3);
    assert!(
        errors[0].message.contains("leave the array empty"),
        "{}",
        errors[0].message
    );
    assert!(resolve(&parse(text), Some("Hard")).is_err());
}

#[test]
fn inherited_array_mutations_overlay_parent_arrays() {
    let text = concat!(
        "Player:\n",
        "    INT [1, 24]\n",
        "    FLOAT [23.21, 324.2, 11.1]\n",
        "Player1{Player}:\n",
        "    +INT [3, 2]\n",
        "    -FLOAT [11.1]\n",
    );
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "unexpected errors: {:#?}",
        messages(&errors)
    );

    let document = resolve(&parse(text), None).unwrap_or_else(|err| panic!("{err:#?}"));
    let player1 = document.root["Player1"].as_block().unwrap();
    assert_eq!(
        player1["INT"].value,
        ResolvedValue::Array(vec![
            ResolvedValue::Integer(1),
            ResolvedValue::Integer(24),
            ResolvedValue::Integer(3),
            ResolvedValue::Integer(2),
        ])
    );
    assert_eq!(
        player1["FLOAT"].value,
        ResolvedValue::Array(vec![
            ResolvedValue::Float(23.21),
            ResolvedValue::Float(324.2),
        ])
    );
}

#[test]
fn inherited_append_creates_array_when_parent_has_no_field() {
    let text = concat!(
        "Player:\n",
        "    name \"base\"\n",
        "Player1{Player}:\n",
        "    +INT [3, 2]\n",
    );
    let errors = errors(text);
    assert!(
        errors.is_empty(),
        "unexpected errors: {:#?}",
        messages(&errors)
    );

    let document = resolve(&parse(text), None).unwrap_or_else(|err| panic!("{err:#?}"));
    let player1 = document.root["Player1"].as_block().unwrap();
    assert_eq!(
        player1["INT"].value,
        ResolvedValue::Array(vec![ResolvedValue::Integer(3), ResolvedValue::Integer(2)])
    );
}

#[test]
fn inherited_removal_that_empties_array_is_rejected() {
    let text = concat!(
        "Player:\n",
        "    FLOAT [23.21, 324.2]\n",
        "Player1{Player}:\n",
        "    -FLOAT [23.21, 324.2]\n",
    );
    let errors = errors(text);
    assert_eq!(errors.len(), 1, "unexpected errors: {:#?}", messages(&errors));
    assert!(errors[0].message.contains("leave the array empty"));
    assert!(resolve(&parse(text), None).is_err());
}

#[test]
fn const_array_mutations_are_rejected_in_realm_and_inheritance() {
    for text in [
        concat!(
            "Base:\n",
            "    Const INT [1, 2]\n",
            "    Realm \"Hard\":\n",
            "        +INT [3]\n",
        ),
        concat!(
            "Base:\n",
            "    Const INT [1, 2]\n",
            "Child{Base}:\n",
            "    +INT [3]\n",
        ),
        concat!(
            "Base:\n",
            "    Const INT [1, 2]\n",
            "    +INT [3]\n",
        ),
    ] {
        let errors = errors(text);
        assert_eq!(
            errors.len(),
            1,
            "unexpected errors for {text:?}: {:#?}",
            messages(&errors)
        );
        assert!(
            errors[0].message.contains("constant field"),
            "{}",
            errors[0].message
        );
        let realm = text.contains("Realm").then_some("Hard");
        assert!(resolve(&parse(text), realm).is_err());
    }
}

#[test]
fn json_and_yaml_export_mutated_arrays_identically() {
    let text = concat!(
        "Boss:\n",
        "    INT [1, 24, 366, 54]\n",
        "    FLOAT [23.21, 324.2, 11.1]\n",
        "    Realm \"Hard\":\n",
        "        +INT [3, 2, 14]\n",
        "        -FLOAT [11.1, 23.21]\n",
    );
    let document = resolve(&parse(text), Some("Hard")).unwrap();
    let json: serde_json::Value = serde_json::from_str(&to_json_string(&document, true)).unwrap();
    let yaml: serde_json::Value =
        serde_norway::from_str(&to_yaml_string(&document).unwrap()).unwrap();

    assert_eq!(json, yaml);
    assert_eq!(
        json["Boss"]["INT"],
        serde_json::json!([1, 24, 366, 54, 3, 2, 14])
    );
    assert_eq!(json["Boss"]["FLOAT"], serde_json::json!([324.2]));
    assert_eq!(yaml["Boss"]["INT"], json["Boss"]["INT"]);
    assert_eq!(yaml["Boss"]["FLOAT"], json["Boss"]["FLOAT"]);
}

#[test]
fn legacy_inline_append_syntax_is_reported() {
    let text = "c > ipv6.port [2001:db8::1]:8080 :[+[2001:db8::2]:443]\n";
    let errors = errors(text);
    assert_eq!(
        errors.len(),
        1,
        "unexpected errors: {:#?}",
        messages(&errors)
    );
    assert!(
        errors[0].message.contains(":[+...]"),
        "{}",
        errors[0].message
    );
    assert_eq!(errors[0].range.start.line, 0);
    assert_eq!(errors[0].range.start.character, 33);
}

#[test]
fn append_security_warning_respects_allow_directives() {
    let text = "Server:\n    c > ipv4.port 1.1.1.1:8080\n    +c 169.254.169.254:8080\n";
    let warnings: Vec<_> = diagnostics(text)
        .into_iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::WARNING))
        .collect();
    assert!(
        warnings.iter().any(|diag| diag.range.start.line == 2),
        "expected security warning on appended field: {warnings:#?}"
    );

    let allowed = "Server:\n    c > ipv4.port 1.1.1.1:8080\n    #allow<security.ipv4.metadata>\n    +c 169.254.169.254:8080\n";
    let allowed_warnings: Vec<_> = diagnostics(allowed)
        .into_iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::WARNING))
        .collect();
    assert!(
        !allowed_warnings
            .iter()
            .any(|diag| diag.range.start.line == 3),
        "security warning must be suppressed by allow directive: {allowed_warnings:#?}"
    );
}
