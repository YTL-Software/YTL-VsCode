use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use tower_lsp_server::ls_types::{Diagnostic, Uri};
use ytl_core::cst_parser::parse_to_cst;
use ytl_core::cst_validator::validate;
use ytl_core::lexer::tokenize;
use ytl_core::locales::load_locale;
use ytl_core::model::ResolvedValue;
use ytl_core::resolver::resolve_with_base_dir;
use ytl_core::syntax::SyntaxNode;
use ytl_core::utils::placeholder_name;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ytl-placeholders-{}-{}-{}",
        name,
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn parse(text: &str) -> SyntaxNode {
    SyntaxNode::new_root(parse_to_cst(&tokenize(text)))
}

fn validate_at(text: &str, path: &PathBuf, root: &PathBuf) -> Vec<Diagnostic> {
    let cst = parse(text);
    let uri = Uri::from_file_path(path).expect("file uri");
    validate(
        &cst,
        text,
        &uri,
        Some(root.as_path()),
        &load_locale("en"),
    )
}

#[test]
fn typed_placeholders_are_not_validated_and_ignore_dotenv() {
    let root = temp_dir("validate");
    fs::write(
        root.join(".env"),
        "BAD_PORT=99999\nMETADATA=169.254.169.254\n",
    )
    .unwrap();
    let path = root.join("main.ytl");
    let text = "Server:\n    host $HOST\n    port > port $GOOD_PORT\n    bad > port $BAD_PORT\n    metadata > ipv4 $METADATA\n    missing > port $MISSING\n    ports > port [\n        80\n        $BAD_PORT\n    ]\n    ip > ipv4 1.1.1.1\n    +ip $METADATA\n";

    let diagnostics = validate_at(text, &path, &root);
    assert!(
        diagnostics.is_empty(),
        "placeholders must not be validated or resolved from .env:\n{diagnostics:#?}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn resolver_preserves_placeholders_and_skips_typed_validation() {
    let root = temp_dir("resolve");
    fs::write(root.join(".env"), "BAD_PORT=99999\n").unwrap();
    let text = "Server:\n    port > port $BAD_PORT\n    host $HOST\n    ports > port [\n        80\n        $BAD_PORT\n    ]\n";

    let doc = resolve_with_base_dir(&parse(text), None, &root)
        .unwrap_or_else(|errors| panic!("placeholders must not fail resolution: {errors:#?}"));
    let server = doc.root["Server"].as_block().unwrap();
    assert_eq!(
        server["port"].value,
        ResolvedValue::String("$BAD_PORT".to_string())
    );
    assert_eq!(
        server["host"].value,
        ResolvedValue::String("$HOST".to_string())
    );
    assert_eq!(
        server["ports"].value.as_array().unwrap(),
        &[
            ResolvedValue::Integer(80),
            ResolvedValue::String("$BAD_PORT".to_string()),
        ]
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn recognizes_placeholder_names_only_in_identifier_form() {
    assert_eq!(placeholder_name("$PORT"), Some("PORT"));
    assert_eq!(placeholder_name("$_HOST_1"), Some("_HOST_1"));
    assert_eq!(placeholder_name("$1PORT"), None);
    assert_eq!(placeholder_name("$PORT-A"), None);
    assert_eq!(placeholder_name("$"), None);
    assert_eq!(placeholder_name("PORT"), None);
}
