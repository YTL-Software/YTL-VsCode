use indexmap::IndexMap;
use ytl_core::cst_parser::parse_to_cst;
use ytl_core::export::json::{to_json_string, to_json_value, try_to_json_string};
use ytl_core::lexer::tokenize;
use ytl_core::model::{ResolvedField, ResolvedValue};
use ytl_core::resolver::{ResolveErrorKind, resolve, resolve_with_realms};
use ytl_core::syntax::SyntaxNode;

fn parse(text: &str) -> SyntaxNode {
    SyntaxNode::new_root(parse_to_cst(&tokenize(text)))
}

fn resolve_text(text: &str) -> ytl_core::model::ResolvedDocument {
    resolve(&parse(text), None).unwrap_or_else(|errors| panic!("resolve failed: {errors:#?}"))
}

fn field<'a>(
    doc: &'a ytl_core::model::ResolvedDocument,
    block: &str,
    name: &str,
) -> &'a ResolvedField {
    doc.root[block]
        .as_block()
        .unwrap_or_else(|| panic!("block {block} missing"))
        .get(name)
        .unwrap_or_else(|| panic!("field {block}.{name} missing"))
}

#[test]
fn resolves_all_native_types_to_json() {
    let text = concat!(
        "Config:\n",
        "    ipv4 > ipv4 192.168.1.10\n",
        "    ipv6 > ipv6 2001:db8::1\n",
        "    mac > mac 00:11:22:33:44:55\n",
        "    id > uuid 550e8400-e29b-41d4-a716-446655440000\n",
        "    subnet > cidr 192.168.1.0/24\n",
        "    vector (10, 5, 2)\n",
        "    color (255, 0, 0, 255)\n",
        "    damage 13~30\n",
        "    chance 25%\n",
        "    enabled @true\n",
        "    count 42\n",
        "    speed 3.5\n",
        "    title \"Hello\"\n",
    );
    let doc = resolve_text(text);

    assert!(matches!(
        field(&doc, "Config", "ipv4").value,
        ResolvedValue::Network(_)
    ));
    assert!(matches!(
        field(&doc, "Config", "ipv6").value,
        ResolvedValue::Network(_)
    ));
    assert!(matches!(
        field(&doc, "Config", "mac").value,
        ResolvedValue::Network(_)
    ));
    assert!(matches!(
        field(&doc, "Config", "id").value,
        ResolvedValue::Network(_)
    ));
    assert!(matches!(
        field(&doc, "Config", "subnet").value,
        ResolvedValue::Network(_)
    ));
    assert_eq!(
        field(&doc, "Config", "vector").value,
        ResolvedValue::Vector3 {
            x: 10.0,
            y: 5.0,
            z: 2.0
        }
    );
    assert_eq!(
        field(&doc, "Config", "color").value,
        ResolvedValue::Rgba {
            r: 255,
            g: 0,
            b: 0,
            a: 255
        }
    );
    assert_eq!(
        field(&doc, "Config", "damage").value,
        ResolvedValue::Range {
            min: 13.0,
            max: 30.0
        }
    );
    assert_eq!(
        field(&doc, "Config", "chance").value,
        ResolvedValue::Percentage(25.0)
    );
    assert_eq!(
        field(&doc, "Config", "enabled").value,
        ResolvedValue::Bool(true)
    );
    assert_eq!(
        field(&doc, "Config", "count").value,
        ResolvedValue::Integer(42)
    );
    assert_eq!(
        field(&doc, "Config", "speed").value,
        ResolvedValue::Float(3.5)
    );
    assert_eq!(
        field(&doc, "Config", "title").value,
        ResolvedValue::String("Hello".into())
    );

    let json = to_json_value(&doc).unwrap();
    assert_eq!(json["Config"]["vector"]["x"], 10.0);
    assert_eq!(json["Config"]["color"]["a"], 255);
    assert_eq!(json["Config"]["damage"]["max"], 30.0);
    assert_eq!(json["Config"]["chance"], 25.0);
    assert_eq!(json["Config"]["ipv4"], "192.168.1.10");
    assert_eq!(json["Config"]["enabled"], true);
}

#[test]
fn regex_literals_resolve_to_patterns_without_ytl_wrappers() {
    let text = concat!(
        "Config:\n",
        "    single > regex y'^&$'\n",
        "    group > regex y'^(test)$'\n",
        "    anchored y'^yo$'\n",
        "    patterns > regex [\n",
        "        y'^&$',\n",
        "        y'^(test)$',\n",
        "        y'^yo$',\n",
        "    ]\n",
        "    list:\n",
        "        y'^&$'\n",
        "        y'^(test)$'\n",
        "        y'^yo$'\n",
    );
    let doc = resolve_text(text);

    assert_eq!(
        field(&doc, "Config", "single").value,
        ResolvedValue::String("^&$".into())
    );
    assert_eq!(
        field(&doc, "Config", "group").value,
        ResolvedValue::String("^(test)$".into())
    );
    assert_eq!(
        field(&doc, "Config", "anchored").value,
        ResolvedValue::String("^yo$".into())
    );

    let json = to_json_value(&doc).unwrap();
    assert_eq!(json["Config"]["single"], "^&$");
    assert_eq!(json["Config"]["group"], "^(test)$");
    assert_eq!(json["Config"]["anchored"], "^yo$");
    assert_eq!(
        json["Config"]["patterns"],
        serde_json::json!(["^&$", "^(test)$", "^yo$"])
    );
    assert_eq!(
        json["Config"]["list"],
        serde_json::json!(["^&$", "^(test)$", "^yo$"])
    );
    let text = to_json_string(&doc, true);
    assert!(!text.contains("y'"), "unexpected regex wrapper:\n{text}");
}

#[test]
fn resolves_inheritance_and_detects_cycles() {
    let doc = resolve_text(concat!(
        "Base:\n",
        "    health 100\n",
        "    port > port 8080\n",
        "Child{Base}:\n",
        "    health 50\n",
    ));
    assert_eq!(
        field(&doc, "Child", "health").value,
        ResolvedValue::Integer(50)
    );
    assert_eq!(
        field(&doc, "Child", "port").value,
        ResolvedValue::Integer(8080)
    );

    let errors = resolve(&parse("A{B}:\n    x 1\nB{A}:\n    y 2\n"), None).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.kind == ResolveErrorKind::CyclicInheritance)
    );

    let errors = resolve(&parse("A{Missing}:\n    x 1\n"), None).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.kind == ResolveErrorKind::UnknownParent)
    );
}

#[test]
fn rejects_attach_fields() {
    for text in [
        "Hero:\n    health 10\n    Attach fire.ytl\n",
        "Attach fire.ytl\nHero:\n    health 10\n",
    ] {
        let errors = resolve(&parse(text), None).unwrap_err();
        assert!(
            errors.iter().any(|error| {
                error.kind == ResolveErrorKind::InvalidValue
                    && error.message == "Attach is not supported in 0.5.0."
            }),
            "Attach must be rejected, got {errors:#?}"
        );
    }
}

#[test]
fn applies_only_the_active_realm_overlay() {
    let text = concat!(
        "Server:\n",
        "    host \"dev.local\"\n",
        "    port 8080\n",
        "    Realm \"prod\":\n",
        "        host \"prod.example.com\"\n",
        "        port 443\n",
        "    Realm \"test\":\n",
        "        port 9000\n",
    );
    let base = resolve(&parse(text), None).unwrap();
    assert_eq!(
        field(&base, "Server", "host").value,
        ResolvedValue::String("dev.local".into())
    );
    assert_eq!(
        field(&base, "Server", "port").value,
        ResolvedValue::Integer(8080)
    );

    let prod = resolve(&parse(text), Some("prod")).unwrap();
    assert_eq!(
        field(&prod, "Server", "host").value,
        ResolvedValue::String("prod.example.com".into())
    );
    assert_eq!(
        field(&prod, "Server", "port").value,
        ResolvedValue::Integer(443)
    );

    let test = resolve(&parse(text), Some("test")).unwrap();
    assert_eq!(
        field(&test, "Server", "port").value,
        ResolvedValue::Integer(9000)
    );
    assert_eq!(
        field(&test, "Server", "host").value,
        ResolvedValue::String("dev.local".into())
    );
}

#[test]
fn realm_overlay_is_not_inherited_but_child_realm_still_applies() {
    let text = concat!(
        "Base:\n",
        "    value 1\n",
        "    Realm \"C\":\n",
        "        value 2\n",
        "Child{Base}:\n",
        "    other 3\n",
        "RealmChild{Base}:\n",
        "    Realm \"C\":\n",
        "        value 4\n",
    );

    let document = resolve(&parse(text), Some("C")).unwrap();
    assert_eq!(
        field(&document, "Base", "value").value,
        ResolvedValue::Integer(2)
    );
    assert_eq!(
        field(&document, "Child", "value").value,
        ResolvedValue::Integer(1)
    );
    assert_eq!(
        field(&document, "RealmChild", "value").value,
        ResolvedValue::Integer(4)
    );
}

#[test]
fn resolve_with_realms_lists_each_declared_realm_once_in_document_order() {
    let text = concat!(
        "Server:\n",
        "    Realm \"Hard\":\n",
        "        port 443\n",
        "    Realm \"Easy\":\n",
        "        port 80\n",
        "Client:\n",
        "    Realm \"Hard\":\n",
        "        retries 3\n",
    );

    let (_, realms) = resolve_with_realms(&parse(text), None, std::path::Path::new(".")).unwrap();
    assert_eq!(realms, vec!["Hard", "Easy"]);
}

#[test]
fn unknown_active_realm_is_an_error() {
    let text = concat!(
        "Server:\n",
        "    Realm \"Easy\":\n",
        "        port 80\n",
        "    Realm \"Hard\":\n",
        "        port 443\n",
    );

    resolve(&parse(text), None).unwrap();
    resolve(&parse(text), Some("Easy")).unwrap();
    resolve(&parse(text), Some("Hard")).unwrap();

    let errors = resolve(&parse(text), Some("vsvsvs")).unwrap_err();
    assert_eq!(errors.len(), 1, "{errors:#?}");
    assert_eq!(errors[0].kind, ResolveErrorKind::UnknownRealm);
    assert!(errors[0].message.contains("unknown realm 'vsvsvs'"));
    assert_eq!(errors[0].range, None);
}

#[test]
fn reports_const_violations_in_children_and_realms() {
    let child = concat!(
        "Base:\n",
        "    Const port 8080\n",
        "Child{Base}:\n",
        "    port 9000\n",
    );
    let errors = resolve(&parse(child), None).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.kind == ResolveErrorKind::ConstViolation)
    );

    let realm = concat!(
        "Server:\n",
        "    Const port 8080\n",
        "    Realm \"prod\":\n",
        "        port 443\n",
    );
    let errors = resolve(&parse(realm), Some("prod")).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.kind == ResolveErrorKind::ConstViolation)
    );

    let base = resolve_text("Server:\n    Const port 8080\n");
    assert!(field(&base, "Server", "port").is_const);
}

#[test]
fn resolves_nested_blocks_templates_and_references() {
    let text = concat!(
        "Master:\n",
        "    ip > ipv4 10.0.0.1\n",
        "    Zone:\n",
        "        name \"central\"\n",
        "Client:\n",
        "    addr *Master.ip\n",
        "Template Weapon(name > string, damage > int):\n",
        "    title name\n",
        "    power damage\n",
        "Sword: Weapon(\"Excalibur\", 12)\n",
    );
    let doc = resolve_text(text);

    let master = doc.root["Master"].as_block().unwrap();
    let zone = master["Zone"].value.as_block().unwrap();
    assert_eq!(zone["name"].value, ResolvedValue::String("central".into()));
    assert_eq!(
        field(&doc, "Client", "addr").value,
        ResolvedValue::Network("10.0.0.1".into())
    );
    assert_eq!(
        field(&doc, "Sword", "title").value,
        ResolvedValue::String("Excalibur".into())
    );
    assert_eq!(
        field(&doc, "Sword", "power").value,
        ResolvedValue::Integer(12)
    );
}

#[test]
fn resolved_json_round_trips_through_serde_json() {
    let doc = resolve_text(concat!(
        "Entity:\n",
        "    name \"Goblin\"\n",
        "    hp 10\n",
        "    position (1, 2, 3)\n",
        "    color (10, 20, 30, 255)\n",
        "    drop 50%\n",
        "    damage 1~5\n",
        "    ip > ipv4 127.0.0.1\n",
    ));
    let json = to_json_string(&doc, true);
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["Entity"]["name"], "Goblin");
    assert_eq!(parsed["Entity"]["hp"], 10);
    assert_eq!(parsed["Entity"]["position"]["z"], 3.0);
    assert_eq!(parsed["Entity"]["color"]["r"], 10);
    assert_eq!(parsed["Entity"]["drop"], 50.0);
    assert_eq!(parsed["Entity"]["damage"]["min"], 1.0);
    assert_eq!(parsed["Entity"]["ip"], "127.0.0.1");
    assert!(json.contains('\n'));

    let compact = to_json_string(&doc, false);
    assert!(!compact.contains('\n'));
    assert!(to_json_value(&doc).is_ok());
}

#[test]
fn pretty_json_inlines_ranges_and_vectors() {
    let doc = resolve_text(concat!(
        "Config:\n",
        "    minmax_damage 12~20\n",
        "    position (1, 2, 3)\n",
        "    offset (0, 1.5, 0.2)\n",
        "    size (32, 32)\n",
        "    ranges [1~2, 3~4]\n",
        "    note \"__YTL_RANGE_0__\"\n",
    ));

    let expected = concat!(
        "{\n",
        "  \"Config\": {\n",
        "    \"minmax_damage\": { \"min\": 12.0, \"max\": 20.0 },\n",
        "    \"position\": { \"x\": 1.0, \"y\": 2.0, \"z\": 3.0 },\n",
        "    \"offset\": { \"x\": 0.0, \"y\": 1.5, \"z\": 0.2 },\n",
        "    \"size\": { \"x\": 32.0, \"y\": 32.0 },\n",
        "    \"ranges\": [\n",
        "      { \"min\": 1.0, \"max\": 2.0 },\n",
        "      { \"min\": 3.0, \"max\": 4.0 }\n",
        "    ],\n",
        "    \"note\": \"__YTL_RANGE_0__\"\n",
        "  }\n",
        "}",
    );
    let json = to_json_string(&doc, true);
    assert_eq!(json, expected);
    assert_eq!(try_to_json_string(&doc, true).unwrap(), expected);
    assert!(json.contains("\"offset\": { \"x\": 0.0, \"y\": 1.5, \"z\": 0.2 }"));
    assert!(json.contains("\"size\": { \"x\": 32.0, \"y\": 32.0 }"));
    assert!(!json.contains("\"size\": { \"x\": 32.0, \"y\": 32.0, \"z\""));

    let compact = to_json_string(&doc, false);
    assert!(!compact.contains('\n'));
    assert!(compact.contains("\"minmax_damage\":{\"min\":12.0,\"max\":20.0}"));
    assert!(compact.contains("\"min\":1.0,\"max\":2.0"));
    assert!(compact.contains("\"offset\":{\"x\":0.0,\"y\":1.5,\"z\":0.2}"));
    assert!(compact.contains("\"size\":{\"x\":32.0,\"y\":32.0}"));

    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["Config"]["minmax_damage"]["min"], 12.0);
    assert_eq!(parsed["Config"]["minmax_damage"]["max"], 20.0);
    assert_eq!(parsed["Config"]["offset"]["x"], 0.0);
    assert_eq!(parsed["Config"]["offset"]["y"], 1.5);
    assert_eq!(parsed["Config"]["offset"]["z"], 0.2);
    assert_eq!(parsed["Config"]["size"]["x"], 32.0);
    assert_eq!(parsed["Config"]["size"]["y"], 32.0);
    assert!(parsed["Config"]["size"].get("z").is_none());
    assert_eq!(parsed["Config"]["note"], "__YTL_RANGE_0__");
}

#[test]
fn reserializes_fields_transparently() {
    let mut fields = IndexMap::new();
    fields.insert(
        "x".to_string(),
        ResolvedField::constant(ResolvedValue::Integer(7)),
    );
    let doc = ytl_core::model::ResolvedDocument {
        root: IndexMap::from([("Block".to_string(), ResolvedValue::Block(fields))]),
    };
    let value = to_json_value(&doc).unwrap();
    assert_eq!(value, serde_json::json!({"Block": {"x": 7}}));
}

#[test]
fn rejects_const_override_even_with_const() {
    let child = concat!(
        "Base:\n",
        "    Const port 8080\n",
        "Child{Base}:\n",
        "    Const port 9000\n",
    );
    let errors = resolve(&parse(child), None).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.kind == ResolveErrorKind::ConstViolation)
    );

    let realm = concat!(
        "Server:\n",
        "    Const port 8080\n",
        "    Realm \"prod\":\n",
        "        Const port 443\n",
    );
    let errors = resolve(&parse(realm), Some("prod")).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.kind == ResolveErrorKind::ConstViolation)
    );
}

#[test]
fn resolves_at_prefixed_booleans() {
    let text = concat!(
        "Config:\n",
        "    enabled @true\n",
        "    disabled @false\n",
        "    typed_on > bool @true\n",
        "    typed_off > bool @false\n",
    );
    let doc = resolve_text(text);

    assert_eq!(
        field(&doc, "Config", "enabled").value,
        ResolvedValue::Bool(true)
    );
    assert_eq!(
        field(&doc, "Config", "disabled").value,
        ResolvedValue::Bool(false)
    );
    assert_eq!(
        field(&doc, "Config", "typed_on").value,
        ResolvedValue::Bool(true)
    );
    assert_eq!(
        field(&doc, "Config", "typed_off").value,
        ResolvedValue::Bool(false)
    );

    let json = to_json_value(&doc).unwrap();
    assert_eq!(json["Config"]["enabled"], true);
    assert_eq!(json["Config"]["disabled"], false);
}

#[test]
fn json_exports_at_prefixed_constants_without_ytl_prefix() {
    let text = concat!(
        "bool:\n",
        "    test_1_bool @true\n",
        "    test_2_bool @false\n",
        "    test_1_constant @Inf\n",
        "    test_2_constant @NaN\n",
        "    test_3_constant @nil\n",
        "    test_4_constant @none\n",
        "    test_5_constant @null\n",
        "    quoted_inf \"@Inf\"\n",
        "    quoted_nan '@NaN'\n",
        "    quoted_null \"@null\"\n",
        "    values [@Inf, @NaN, @nil, @none, @null, @true, \"@Inf\"]\n",
    );
    let doc = resolve_text(text);

    assert_eq!(field(&doc, "bool", "test_1_bool").value, ResolvedValue::Bool(true));
    assert_eq!(field(&doc, "bool", "test_2_bool").value, ResolvedValue::Bool(false));
    assert_eq!(
        field(&doc, "bool", "test_1_constant").value,
        ResolvedValue::String("Inf".into())
    );
    assert_eq!(
        field(&doc, "bool", "test_2_constant").value,
        ResolvedValue::String("NaN".into())
    );
    assert_eq!(field(&doc, "bool", "test_3_constant").value, ResolvedValue::Null);
    assert_eq!(field(&doc, "bool", "test_4_constant").value, ResolvedValue::Null);
    assert_eq!(field(&doc, "bool", "test_5_constant").value, ResolvedValue::Null);
    assert_eq!(
        field(&doc, "bool", "quoted_inf").value,
        ResolvedValue::String("@Inf".into())
    );
    assert_eq!(
        field(&doc, "bool", "quoted_nan").value,
        ResolvedValue::String("@NaN".into())
    );
    assert_eq!(
        field(&doc, "bool", "quoted_null").value,
        ResolvedValue::String("@null".into())
    );

    let json = to_json_string(&doc, false);
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    let block = &parsed["bool"];
    assert_eq!(block["test_1_bool"], true);
    assert_eq!(block["test_2_bool"], false);
    assert_eq!(block["test_1_constant"], "Inf");
    assert_eq!(block["test_2_constant"], "NaN");
    assert!(block["test_3_constant"].is_null());
    assert!(block["test_4_constant"].is_null());
    assert!(block["test_5_constant"].is_null());
    assert_eq!(block["quoted_inf"], "@Inf");
    assert_eq!(block["quoted_nan"], "@NaN");
    assert_eq!(block["quoted_null"], "@null");
    assert_eq!(
        block["values"],
        serde_json::json!(["Inf", "NaN", null, null, null, true, "@Inf"])
    );
    assert_eq!(serde_json::from_str::<serde_json::Value>(&json).unwrap(), parsed);
    assert!(!json.contains("Infinity"));
    assert!(!json.contains(":NaN"));
    assert!(!json.contains(":Inf"));
}

#[test]
fn resolves_indented_string_list_block() {
    let text = concat!(
        "GameMode:\n",
        "    map_rotation:\n",
        "        \"de_dust2\"\n",
        "        \"de_inferno\"\n",
    );
    let doc = resolve_text(text);

    let game_mode = doc.root["GameMode"].as_block().unwrap();
    assert_eq!(
        game_mode["map_rotation"].value,
        ResolvedValue::Array(vec![
            ResolvedValue::String("de_dust2".into()),
            ResolvedValue::String("de_inferno".into()),
        ])
    );

    let json = to_json_value(&doc).unwrap();
    assert_eq!(
        json["GameMode"]["map_rotation"],
        serde_json::json!(["de_dust2", "de_inferno"])
    );
}

#[test]
fn bare_boolean_literals_are_rejected_by_resolver() {
    for text in [
        "Config:\n    enabled true\n",
        "Config:\n    flags [@true, false]\n",
        "Config:\n    enabled > bool true\n",
    ] {
        let errors = resolve(&parse(text), None).unwrap_err();
        assert!(
            errors.iter().any(|error| {
                error.kind == ResolveErrorKind::InvalidValue
                    && error.message.contains("must use '@'")
            }),
            "bare boolean must be rejected in {text:?}: {errors:#?}"
        );
    }

    let doc = resolve_text("Config:\n    on @true\n    off @FALSE\n");
    assert_eq!(field(&doc, "Config", "on").value, ResolvedValue::Bool(true));
    assert_eq!(
        field(&doc, "Config", "off").value,
        ResolvedValue::Bool(false)
    );
}

#[test]
fn resolves_vec_template_parameters_and_rejects_wrong_arity() {
    let text = concat!(
        "Template Aim(offset > vec2, normal > vec3):\n",
        "    offset offset\n",
        "    normal normal\n",
        "\n",
        "C: Aim((0, 5), (0, 0, 1))\n",
    );
    let doc = resolve_text(text);
    assert_eq!(
        field(&doc, "C", "offset").value,
        ResolvedValue::Vector2 { x: 0.0, y: 5.0 }
    );
    assert_eq!(
        field(&doc, "C", "normal").value,
        ResolvedValue::Vector3 {
            x: 0.0,
            y: 0.0,
            z: 1.0
        }
    );

    let bad = "Template Aim(offset > vec2):\n    offset offset\n\nC: Aim((0, 5, 1))\n";
    let errors = resolve(&parse(bad), None).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.kind == ResolveErrorKind::InvalidValue),
        "vec2 template argument with three components must fail: {errors:#?}"
    );
}

#[test]
fn resolves_single_line_arrays_with_and_without_trailing_comma() {
    for array in ["c[1, 2, 3]", "c[1, 2, 3,]", "c [1, 2, 3,]"] {
        let text = format!("Config:\n    {array}\n");
        let doc = resolve_text(&text);
        assert_eq!(
            field(&doc, "Config", "c").value,
            ResolvedValue::Array(vec![
                ResolvedValue::Integer(1),
                ResolvedValue::Integer(2),
                ResolvedValue::Integer(3),
            ])
        );
    }

    let doc = resolve_text("Config:\n    c[1, \"two\", @true, @false, 2.5,]\n");
    assert_eq!(
        field(&doc, "Config", "c").value,
        ResolvedValue::Array(vec![
            ResolvedValue::Integer(1),
            ResolvedValue::String("two".into()),
            ResolvedValue::Bool(true),
            ResolvedValue::Bool(false),
            ResolvedValue::Float(2.5),
        ])
    );
}

#[test]
fn resolves_multiline_arrays_with_and_without_trailing_comma() {
    let cases = [
        concat!(
            "Config:\n",
            "    c[\n",
            "        1,\n",
            "        1,\n",
            "        2,\n",
            "        3,\n",
            "        4\n",
            "    ]\n",
        ),
        concat!(
            "Config:\n",
            "    c[\n",
            "        1,\n",
            "        1,\n",
            "        2,\n",
            "        3,\n",
            "        4,\n",
            "    ]\n",
        ),
    ];

    for text in cases {
        let doc = resolve_text(text);
        assert_eq!(
            field(&doc, "Config", "c").value,
            ResolvedValue::Array(vec![
                ResolvedValue::Integer(1),
                ResolvedValue::Integer(1),
                ResolvedValue::Integer(2),
                ResolvedValue::Integer(3),
                ResolvedValue::Integer(4),
            ])
        );
    }
}

#[test]
fn resolves_arrays_with_comments_and_trailing_comma() {
    let text = concat!(
        "Config:\n",
        "    c[\n",
        "        1,\n",
        "        // skipped\n",
        "        2,\n",
        "        # also skipped\n",
        "        3,\n",
        "    ]\n",
    );
    let doc = resolve_text(text);
    assert_eq!(
        field(&doc, "Config", "c").value,
        ResolvedValue::Array(vec![
            ResolvedValue::Integer(1),
            ResolvedValue::Integer(2),
            ResolvedValue::Integer(3),
        ])
    );
}

#[test]
fn normalizes_and_dedents_multiline_string_literals() {
    let lf = concat!(
        "Config:\n",
        "    motd \"\n",
        "        Welcome\n",
        "        Line 2\n",
        "\n",
        "          Indented\n",
        "    \"\n",
    );
    let expected = "Welcome\nLine 2\n\n  Indented";
    let doc = resolve_text(lf);
    assert_eq!(
        field(&doc, "Config", "motd").value,
        ResolvedValue::String(expected.into())
    );
    let json = to_json_value(&doc).unwrap();
    assert_eq!(json["Config"]["motd"], expected);

    let crlf = lf.replace('\n', "\r\n");
    let crlf_doc = resolve_text(&crlf);
    assert_eq!(
        field(&crlf_doc, "Config", "motd").value,
        ResolvedValue::String(expected.into())
    );
}

#[test]
fn rejects_non_finite_numbers() {
    let cases = [
        "Config:\n    value > float NaN\n",
        "Config:\n    value > number inf\n",
        "Config:\n    value 1e309\n",
        "Config:\n    value > percentage inf%\n",
        "Config:\n    value > range NaN~10\n",
        "Config:\n    value (1, inf)\n",
        "Config:\n    values > float [1.5, NaN]\n",
    ];

    for text in cases {
        let errors = resolve(&parse(text), None).unwrap_err();
        assert!(
            errors.iter().any(|error| {
                error.kind == ResolveErrorKind::InvalidValue
                    && error.message.contains("finite")
            }),
            "missing finite-number error for {text:?}: {errors:#?}"
        );
    }
}

#[test]
fn reports_reference_to_unknown_block() {
    let errors = resolve(&parse("Client:\n    addr *Missing.field\n"), None).unwrap_err();
    assert!(errors.iter().any(|error| {
        error.kind == ResolveErrorKind::InvalidValue
            && error.message.contains("unknown block")
            && error.message.contains("*Missing.field")
            && error.range.is_some()
    }));
}
