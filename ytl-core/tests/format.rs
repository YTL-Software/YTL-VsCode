use ytl_core::cst_parser::parse_to_cst;
use ytl_core::export::json::to_json_value;
use ytl_core::formatter::{FormatOptions, format_source, format_source_with_options};
use ytl_core::lexer::tokenize;
use ytl_core::resolver::resolve;
use ytl_core::syntax::SyntaxNode;

fn parse(text: &str) -> SyntaxNode {
    let tokens = tokenize(text);
    SyntaxNode::new_root(parse_to_cst(&tokens))
}

fn resolved_json(text: &str) -> serde_json::Value {
    let document = resolve(&parse(text), Some("prod")).unwrap();
    to_json_value(&document).unwrap()
}

#[test]
fn formats_full_document_and_preserves_resolved_values() {
    let source = concat!(
        "# root comment\n",
        "Base:\n",
        "  Const id > uuid 550e8400-e29b-41d4-a716-446655440000\n",
        "  health 100\n",
        "Child{Base}:\n",
        "  health 50\n",
        "  ports > port [\n",
        "    80,\n",
        "    443,\n",
        "  ]\n",
        "  position (1,2,3)\n",
        "  color (255,0,0,255)\n",
        "  damage 13~30\n",
        "  chance 25%\n",
        "  pattern y'^[a-z]+$'\n",
        "  motd \"\n",
        "    Welcome\n",
        "    Line 2\n",
        "  \"\n",
        "  // field comment\n",
        "  Realm \"prod\":\n",
        "    port > port 443\n",
        "Master:\n",
        "  value 42\n",
        "Ref:\n",
        "  target *Master.value\n",
        "Template Weapon(name > string, damage > range):\n",
        "  label name\n",
        "  damage damage\n",
        "IronSword: Weapon(\"Iron Sword\", 5~10)\n",
    );
    let before = resolved_json(source);
    let formatted = format_source(source).unwrap();
    let after = resolved_json(&formatted);

    assert_eq!(before, after);
    assert!(formatted.contains("Child{Base}:\n    health 50\n"));
    assert!(formatted.contains("    ports > port [\n        80,\n        443,\n    ]\n"));
    assert!(formatted.contains("    position (1, 2, 3)\n"));
    assert!(formatted.contains("    color (255, 0, 0, 255)\n"));
    assert!(formatted.contains("    Realm \"prod\":\n        port > port 443\n"));
    assert!(formatted.contains("Template Weapon(name > string, damage > range):\n"));
    assert!(formatted.contains("IronSword: Weapon(\"Iron Sword\", 5~10)\n"));
    assert!(formatted.contains("# root comment\n"));
    assert!(formatted.contains("    // field comment\n"));
    assert_eq!(format_source(&formatted).unwrap(), formatted);
}

#[test]
fn formats_valid_complex_fixture_idempotently() {
    let source = include_str!("stress/fixtures/valid_complex.ytl").replace("\r\n", "\n");
    let formatted = format_source(&source).unwrap();
    assert_eq!(format_source(&formatted).unwrap(), formatted);
    assert!(formatted.contains("Server{NetworkNode, Metrics}:\n"));
    assert!(formatted.contains("    Const MaxPlayers 64\n"));
    assert!(formatted.contains("    Realm \"prod\":\n        host \"prod.example.com\"\n"));
}

#[test]
fn preserves_adjacent_operator_like_values_and_single_quoted_strings() {
    let source = concat!(
        "Server:\n",
        "  name 'hello world'\n",
        "  path-ish foo-bar\n",
        "  signed -5\n",
        "  spaced 1 - 2\n",
        "  /* block comment */\n",
        "  # hash comment\n",
    );
    let formatted = format_source(source).unwrap();
    assert_eq!(
        formatted,
        concat!(
            "Server:\n",
            "    name 'hello world'\n",
            "    path-ish foo-bar\n",
            "    signed -5\n",
            "    spaced 1 - 2\n",
            "    /* block comment */\n",
            "    # hash comment\n",
        )
    );
}

#[test]
fn preserves_unquoted_relative_paths_and_emails() {
    let source = concat!(
        "Hero:\n",
        "    Include base.ytl\n",
        "    contact ops@example.com\n",
        "    unix /usr/local/share/ytl/base.ytl\n",
    );
    let formatted = format_source(source).unwrap();
    assert_eq!(
        formatted,
        concat!(
            "Hero:\n",
            "    Include base.ytl\n",
            "    contact ops@example.com\n",
            "    unix /usr/local/share/ytl/base.ytl\n",
        )
    );
}

#[test]
fn aligns_consecutive_calls_of_the_same_template_by_argument_width() {
    let source = concat!(
        "Template Sword(name > string, damage > range, ability > bool):\n",
        "    name name\n",
        "    damage damage\n",
        "    ability ability\n",
        "\n",
        "IronSword: Sword(\"Iron\", 5~10, @true)\n",
        "WoodSword: Sword(\"Wooden\", 7~12, @false)\n",
    );
    let formatted = format_source(source).unwrap();
    assert!(
        formatted.contains(
            "IronSword: Sword(\"Iron\",   5~10, @true)\nWoodSword: Sword(\"Wooden\", 7~12, @false)\n"
        )
    );
    assert_eq!(format_source(&formatted).unwrap(), formatted);
}

#[test]
fn aligns_template_call_columns_across_different_block_names() {
    let source = concat!(
        "Template Sword(damage > range, crit > percentage, drop > percentage, rarity > string, unique > bool):\n",
        "    damage damage\n",
        "\n",
        "IronSword: Sword(100~125, 30%, 45%, \"Common\", @true)\n",
        "WoodSword: Sword(12~20, 3%, 25%, \"Wood\", @false)\n",
        "StoneSword: Sword(40~70, 10%, 30%, \"Common\", @true)\n",
        "HellSword: Sword(400~750, 45%, 100%, \"Legendary\", @true)\n",
        "IceSword: Sword(300~604, 50%, 125%, \"Legendary\", @true)\n",
    );
    let formatted = format_source(source).unwrap();
    assert!(
        formatted.contains(concat!(
            "IronSword:  Sword(100~125, 30%, 45%,  \"Common\",    @true)\n",
            "WoodSword:  Sword(12~20,   3%,  25%,  \"Wood\",      @false)\n",
            "StoneSword: Sword(40~70,   10%, 30%,  \"Common\",    @true)\n",
            "HellSword:  Sword(400~750, 45%, 100%, \"Legendary\", @true)\n",
            "IceSword:   Sword(300~604, 50%, 125%, \"Legendary\", @true)\n",
        ))
    );
    assert_eq!(format_source(&formatted).unwrap(), formatted);
}

#[test]
fn formats_template_arguments_with_space_after_comma_before_boolean() {
    let source = concat!(
        "Template Item(rarity > string, active > bool):\n",
        "    rarity rarity\n",
        "    active active\n",
        "\n",
        "Legendary: Item(\"Legendary\",@true)\n",
    );
    let formatted = format_source(source).unwrap();
    assert!(formatted.contains("Legendary: Item(\"Legendary\", @true)\n"));
    assert_eq!(format_source(&formatted).unwrap(), formatted);
}

#[test]
fn preserves_blank_lines_and_removes_trailing_whitespace() {
    let source = "Server:   \n  host \"dev\"   \n\n  port 8080\n\n";
    let formatted = format_source(source).unwrap();
    assert_eq!(
        formatted,
        "Server:\n    host \"dev\"\n\n    port 8080\n\n"
    );
}

#[test]
fn supports_custom_indent_width() {
    let source = "Server:\n  host \"dev\"\n";
    let formatted = format_source_with_options(
        source,
        FormatOptions {
            indent_width: 2,
        },
    )
    .unwrap();
    assert_eq!(formatted, "Server:\n  host \"dev\"\n");
}

#[test]
fn refuses_to_format_unclosed_literals_and_delimiters() {
    assert!(format_source("Server:\n    motd \"unclosed\n").is_err());
    assert!(format_source("Server:\n    ports [80, 443\n").is_err());
    assert!(format_source("Server:\n    /* unclosed\n").is_err());
}
