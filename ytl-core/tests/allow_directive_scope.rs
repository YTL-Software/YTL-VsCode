use tower_lsp_server::ls_types::{Diagnostic, DiagnosticSeverity, Uri};
use ytl_core::cst_parser::parse_to_cst;
use ytl_core::cst_validator::validate;
use ytl_core::lexer::tokenize;
use ytl_core::locales::load_locale;
use ytl_core::syntax::SyntaxNode;

fn validate_text(text: &str) -> Vec<Diagnostic> {
    validate_text_locale(text, "en")
}

fn validate_text_locale(text: &str, locale_name: &str) -> Vec<Diagnostic> {
    let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
    let uri: Uri = "file:///tmp/allow_scope.ytl".parse().unwrap();
    validate(&cst, text, &uri, None, &load_locale(locale_name))
}

fn warning_count(diagnostics: &[Diagnostic]) -> usize {
    diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Some(DiagnosticSeverity::WARNING))
        .count()
}

#[test]
fn document_level_cidr_allow_covers_all_root_blocks() {
    let body = "C:\n    net > cidr 0.0.0.0/0\nCs:\n    net > cidr 1.1.1.1/1\n";
    let without_allow = validate_text(body);
    assert!(
        warning_count(&without_allow) >= 2,
        "baseline must report cidr warnings:\n{without_allow:#?}"
    );

    let text = format!("#allow<security.cidr>\n{body}");
    let diagnostics = validate_text(&text);
    assert_eq!(
        warning_count(&diagnostics),
        0,
        "one document-level cidr allow must cover C:, Cs: and every following block:\n{diagnostics:#?}"
    );
}

#[test]
fn document_level_wildcard_allow_covers_all_root_blocks_and_types() {
    let body = "C:\n    net > cidr 0.0.0.0/0\n    mac > mac ff:ff:ff:ff:ff:ff\nCs:\n    net > cidr 1.1.1.1/1\n    endpoint > url http://169.254.169.254/\n";
    let without_allow = validate_text(body);
    assert!(
        warning_count(&without_allow) >= 4,
        "baseline must report security warnings:\n{without_allow:#?}"
    );

    let text = format!("#allow<security.*>\n{body}");
    let diagnostics = validate_text(&text);
    assert_eq!(
        warning_count(&diagnostics),
        0,
        "one document-level wildcard allow must cover all root blocks and security types:\n{diagnostics:#?}"
    );
}

fn warning_messages(diagnostics: &[Diagnostic]) -> Vec<&str> {
    diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Some(DiagnosticSeverity::WARNING))
        .map(|diagnostic| diagnostic.message.as_str())
        .collect()
}

#[test]
fn granular_ipv4_metadata_allow_keeps_link_local_and_loopback() {
    let body = "C:\n    metadata > ipv4 169.254.169.254\n    link > ipv4 169.254.10.1\n    loop > ipv4 127.0.0.2\n";
    assert_eq!(warning_count(&validate_text(body)), 3);

    let text = format!("#allow<security.ipv4.metadata>\n{body}");
    let diagnostics = validate_text(&text);
    let messages = warning_messages(&diagnostics);
    assert_eq!(messages.len(), 2, "{diagnostics:#?}");
    assert!(messages.iter().all(|m| !m.contains("169.254.169.254")));
    assert!(messages.iter().any(|m| m.contains("169.254.10.1")));
    assert!(messages.iter().any(|m| m.contains("127.0.0.2")));
}

#[test]
fn ipv4_all_allow_does_not_suppress_ipv6_or_port() {
    let body =
        "C:\n    v4 > ipv4 169.254.169.254\n    v6 > ipv6 fd00:ec2::254\n    p > port 6379\n";
    assert_eq!(warning_count(&validate_text(body)), 3);

    let text = format!("#allow<security.ipv4.all>\n{body}");
    let diagnostics = validate_text(&text);
    let messages = warning_messages(&diagnostics);
    assert_eq!(messages.len(), 2, "{diagnostics:#?}");
    assert!(messages.iter().all(|m| !m.contains("169.254.169.254")));
    assert!(messages.iter().any(|m| m.contains("fd00:ec2::254")));
    assert!(messages.iter().any(|m| m.contains("6379")));
}

#[test]
fn granular_port_allow_keeps_other_port_rules() {
    let body = "C:\n    db > port 6379\n    ssh > port 22\n";
    assert_eq!(warning_count(&validate_text(body)), 2);

    let text = format!("#allow<security.port.dangerous>\n{body}");
    let diagnostics = validate_text(&text);
    let messages = warning_messages(&diagnostics);
    assert_eq!(messages.len(), 1, "{diagnostics:#?}");
    assert!(messages[0].contains("22"));
    assert!(!messages[0].contains("6379"));
}

#[test]
fn scoped_granular_allow_only_covers_its_target_field() {
    let text = "C:\n    #allow<security.ipv4.metadata>\n    first > ipv4 169.254.169.254\n    second > ipv4 169.254.169.254\n";
    let diagnostics = validate_text(text);
    let messages = warning_messages(&diagnostics);
    assert_eq!(messages.len(), 1, "{diagnostics:#?}");
    assert!(messages[0].contains("169.254.169.254"));
}

#[test]
fn info_warning_is_suppressed_by_category_but_not_granular_rule() {
    let body = "C:\n    game > port 27015\n";
    let info_count = |text: &str| {
        validate_text(text)
            .iter()
            .filter(|diagnostic| diagnostic.severity == Some(DiagnosticSeverity::INFORMATION))
            .count()
    };
    assert_eq!(info_count(body), 1);
    assert_eq!(
        info_count(&format!("#allow<security.port.dangerous>\n{body}")),
        1
    );
    assert_eq!(info_count(&format!("#allow<security.port.all>\n{body}")), 0);
}

#[test]
fn unknown_granular_rule_is_reported_with_target_range() {
    let text = "#allow<security.ipv4.bogus>\nC:\n    v > ipv4 1.1.1.1\n";
    let diagnostics = validate_text_locale(text, "en");
    let warning = diagnostics
        .iter()
        .find(|diagnostic| diagnostic.message.contains("unknown security rule"))
        .expect("unknown rule diagnostic");
    assert!(warning.message.contains("security.ipv4.bogus"));
    assert_eq!(warning.range.start.line, 0);
    assert_eq!(warning.range.start.character, 7);
    assert_eq!(
        warning.range.end.character,
        7 + "security.ipv4.bogus".len() as u32
    );

    let ru = validate_text_locale(text, "ru");
    assert!(ru.iter().any(|diagnostic| {
        diagnostic
            .message
            .contains("неизвестное правило безопасности")
    }));
}

#[test]
fn delegated_checks_keep_the_callee_rule_id() {
    let locale = load_locale("en");
    let cidr = ytl_core::security::check_cidr_security("169.254.169.254/32", &locale)
        .expect("ipv4 metadata");
    assert_eq!(cidr.rule_id(), Some("security.ipv4.metadata"));

    let cidr_net = ytl_core::security::check_cidr_security("169.254.169.0/24", &locale)
        .expect("cidr metadata");
    assert_eq!(cidr_net.rule_id(), Some("security.cidr.metadata"));

    let url = ytl_core::security::check_url_security("http://169.254.169.254/", &locale)
        .expect("url metadata");
    assert_eq!(url.rule_id(), Some("security.ipv4.metadata"));

    let port = ytl_core::security::check_url_security("http://example.com:6379/", &locale)
        .expect("url dangerous port");
    assert_eq!(port.rule_id(), Some("security.port.dangerous"));
}
