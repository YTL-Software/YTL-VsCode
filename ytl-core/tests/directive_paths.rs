use tower_lsp_server::ls_types::{Diagnostic, DiagnosticSeverity, Uri};
use ytl_core::cst_parser::parse_to_cst;
use ytl_core::cst_validator::validate;
use ytl_core::lexer::tokenize;
use ytl_core::locales::load_locale;
use ytl_core::syntax::{SyntaxNode, YtlKind};

fn parse(text: &str) -> SyntaxNode {
    SyntaxNode::new_root(parse_to_cst(&tokenize(text)))
}

fn field_values(cst: &SyntaxNode, field_name: &str) -> Vec<String> {
    cst.descendants()
        .filter(|node| node.kind() == YtlKind::Field)
        .filter(|node| {
            node.children_with_tokens()
                .filter_map(|element| element.into_token())
                .find(|token| token.kind() == YtlKind::FieldName)
                .map(|token| token.text().trim() == field_name)
                .unwrap_or(false)
        })
        .flat_map(|node| {
            node.children_with_tokens()
                .filter_map(|element| element.into_token())
                .filter(|token| token.kind() == YtlKind::FieldValue)
                .map(|token| token.text().to_string())
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn include_path_with_spaces_stops_before_inline_comment() {
    let text = "Include ytl://E:/Game/Diablo II/BlizzardError/2026-12-01 11.00.21/  # source\n";
    let cst = parse(text);

    assert_eq!(cst.text().to_string(), text);
    assert_eq!(
        field_values(&cst, "Include"),
        vec!["ytl://E:/Game/Diablo II/BlizzardError/2026-12-01 11.00.21/".to_string()]
    );
}

#[test]
fn quoted_path_keeps_hash_inside_the_value() {
    let text = "Include \"ytl://E:/Game/Diablo # II/folder/\"\n";
    let cst = parse(text);

    assert_eq!(cst.text().to_string(), text);
    assert_eq!(
        field_values(&cst, "Include"),
        vec!["\"ytl://E:/Game/Diablo # II/folder/\"".to_string()]
    );
}

fn include_errors(text: &str) -> Vec<Diagnostic> {
    let cst = parse(text);
    let uri: Uri = "file:///ytl-core/tests/directive_paths.ytl"
        .parse()
        .expect("static URI must be valid");
    validate(&cst, text, &uri, None, &load_locale("en"))
        .into_iter()
        .filter(|diagnostic| diagnostic.severity == Some(DiagnosticSeverity::ERROR))
        .collect()
}

#[test]
fn include_list_is_validated_per_element() {
    let errors = include_errors("Include ip.ytl, ipv4.ytl\n");
    assert!(errors.is_empty(), "valid list must pass, got {errors:#?}");

    let errors = include_errors("Include ip.ytl, payload.sh\n");
    assert!(
        errors.iter().any(|error| error.message.contains("`.sh`")),
        "payload.sh in the list must be rejected with .sh, got {errors:#?}"
    );
    assert!(
        errors
            .iter()
            .all(|error| !error.message.contains("payload.sh")),
        "invalid extension message must not include the full path, got {errors:#?}"
    );

    let errors = include_errors("Include ip.ytl,\n");
    assert!(
        !errors.is_empty(),
        "trailing comma must report an empty Include element"
    );

    let errors = include_errors("Include C:\\shared\\ip.ytl, ytl://D:/shared/ipv4.ytl\n");
    assert!(
        errors.is_empty(),
        "drive paths and per-element ytl:// must pass, got {errors:#?}"
    );

    let errors = include_errors("Include \"/abs/ip.ytl\", G:/shared/ipv4.ytl\n");
    assert!(
        errors.is_empty(),
        "absolute, quoted and drive paths must pass, got {errors:#?}"
    );
}

#[test]
fn attach_is_rejected_as_unsupported() {
    for text in [
        "Server:\n    Attach component.ytl\n",
        "Attach component.ytl\nServer:\n    value 1\n",
    ] {
        let errors = include_errors(text);
        assert!(
            errors
                .iter()
                .any(|error| error.message == "Attach is not supported in 0.5.0."),
            "Attach must report a removal error, got {errors:#?}"
        );
    }
}

#[test]
fn warden_checks_only_ytl_extension() {
    let locale = load_locale("en");

    for path in [
        "relative.ytl",
        "C:/dir/ip.ytl",
        "G:\\shared\\ip.ytl",
        "/abs/ip.ytl",
        "../up/ip.ytl",
        "ytl://C:/dir/ip.ytl",
        "\"C:\\dir\\ip.ytl\"",
        "ip.ytl::stream",
        "ip.ytl.. ",
        "ip%2Eytl",
        "ip%252Eytl",
    ] {
        assert!(
            ytl_core::warden::check_include_target(path, &locale).is_ok(),
            "valid path must pass: {path}"
        );
    }

    let err = ytl_core::warden::check_include_target("C:/dir/payload.sh", &locale)
        .expect_err("non-ytl extension must fail");
    assert!(
        err.message.contains("`.sh`"),
        "must show .ext, got {}",
        err.message
    );
    assert!(
        !err.message.contains("C:/dir/payload.sh"),
        "must not show full path, got {}",
        err.message
    );

    let err = ytl_core::warden::check_include_target("C:/dir/plain", &locale)
        .expect_err("missing extension must fail");
    assert!(
        err.message.contains("`plain`"),
        "must show file name, got {}",
        err.message
    );

    let err = ytl_core::warden::check_include_target("ytl://C:/dir/", &locale)
        .expect_err("empty file name must fail");
    assert!(
        err.message.contains("C:/dir/"),
        "must show cleaned path, got {}",
        err.message
    );
    assert!(
        !err.message.contains("ytl://"),
        "must strip ytl://, got {}",
        err.message
    );

    assert!(ytl_core::warden::check_include_target("", &locale).is_err());
    assert!(ytl_core::warden::check_include_target("ip%E2%80%8B.ytl", &locale).is_err());
    assert!(ytl_core::warden::check_include_target("ip%00.ytl", &locale).is_err());
    assert!(
        ytl_core::warden::check_include_target("\\\\server\\share\\ip.ytl", &locale).is_ok(),
        "warden must not reject UNC paths, only extension"
    );
}
