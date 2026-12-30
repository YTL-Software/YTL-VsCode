use ytl_core::cst_parser::parse_to_cst;
use ytl_core::export::yaml::to_yaml_string;
use ytl_core::lexer::tokenize;
use ytl_core::resolver::resolve;
use ytl_core::syntax::SyntaxNode;

fn parse(text: &str) -> SyntaxNode {
    SyntaxNode::new_root(parse_to_cst(&tokenize(text)))
}

#[test]
fn serializes_resolved_document_to_valid_yaml() {
    let text = concat!(
        "Config:\n",
        "    name \"Goblin\"\n",
        "    hp 10\n",
        "    speed 2.5\n",
        "    enabled @true\n",
        "    disabled @false\n",
        "    drop 25%\n",
        "    damage 1~5\n",
        "    position (1, 2, 3)\n",
        "    color (10, 20, 30, 255)\n",
        "    ip > ipv4 127.0.0.1\n",
        "    Zone:\n",
        "        title \"nested\"\n",
        "    maps:\n",
        "        \"de_dust2\"\n",
        "        \"de_inferno\"\n",
    );
    let doc = resolve(&parse(text), None).unwrap();
    let yaml = to_yaml_string(&doc).unwrap();
    let parsed: serde_json::Value = serde_norway::from_str(&yaml).unwrap();

    assert!(yaml.contains("Config:"));
    assert_eq!(parsed["Config"]["name"], "Goblin");
    assert_eq!(parsed["Config"]["hp"], 10);
    assert_eq!(parsed["Config"]["speed"], 2.5);
    assert_eq!(parsed["Config"]["enabled"], true);
    assert_eq!(parsed["Config"]["disabled"], false);
    assert_eq!(parsed["Config"]["drop"], 25.0);
    assert_eq!(parsed["Config"]["damage"]["min"], 1.0);
    assert_eq!(parsed["Config"]["position"]["z"], 3.0);
    assert_eq!(parsed["Config"]["color"]["a"], 255);
    assert_eq!(parsed["Config"]["ip"], "127.0.0.1");
    assert_eq!(parsed["Config"]["Zone"]["title"], "nested");
    assert_eq!(
        parsed["Config"]["maps"],
        serde_json::json!(["de_dust2", "de_inferno"])
    );
}

#[test]
fn yaml_exports_at_prefixed_constants_without_ytl_prefix() {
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
    let doc = resolve(&parse(text), None).unwrap();
    let yaml = to_yaml_string(&doc).unwrap();
    let parsed: serde_json::Value = serde_norway::from_str(&yaml).unwrap();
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
}

#[test]
fn yaml_exports_regex_patterns_without_ytl_wrappers() {
    let text = concat!(
        "Config:\n",
        "    single > regex y'^&$'\n",
        "    group > regex y'^(test)$'\n",
        "    anchored y'^yo$'\n",
    );
    let doc = resolve(&parse(text), None).unwrap();
    let yaml = to_yaml_string(&doc).unwrap();
    let parsed: serde_json::Value = serde_norway::from_str(&yaml).unwrap();

    assert_eq!(parsed["Config"]["single"], "^&$");
    assert_eq!(parsed["Config"]["group"], "^(test)$");
    assert_eq!(parsed["Config"]["anchored"], "^yo$");
    assert!(!yaml.contains("y'"), "unexpected regex wrapper:\n{yaml}");
}

#[test]
fn yaml_inlines_ranges_and_vectors_in_flow_style() {
    let text = concat!(
        "Config:\n",
        "    minmax_damage 12~20\n",
        "    position (1, 2, 3)\n",
        "    offset (0, 1.5, 0.2)\n",
        "    size (32, 32)\n",
        "    ranges [1~2, 3~4]\n",
        "    note \"__YTL_RANGE_0__\"\n",
    );
    let doc = resolve(&parse(text), None).unwrap();
    let yaml = to_yaml_string(&doc).unwrap();

    assert!(
        yaml.contains("minmax_damage: { min: 12.0, max: 20.0 }"),
        "unexpected yaml:\n{yaml}"
    );
    assert!(
        yaml.contains("- { min: 1.0, max: 2.0 }"),
        "unexpected yaml:\n{yaml}"
    );
    assert!(
        yaml.contains("- { min: 3.0, max: 4.0 }"),
        "unexpected yaml:\n{yaml}"
    );
    assert!(
        yaml.contains("position: { x: 1.0, y: 2.0, z: 3.0 }"),
        "unexpected yaml:\n{yaml}"
    );
    assert!(
        yaml.contains("offset: { x: 0.0, y: 1.5, z: 0.2 }"),
        "unexpected yaml:\n{yaml}"
    );
    assert!(
        yaml.contains("size: { x: 32.0, y: 32.0 }"),
        "unexpected yaml:\n{yaml}"
    );
    assert!(
        !yaml.contains("size: { x: 32.0, y: 32.0, z"),
        "unexpected yaml:\n{yaml}"
    );

    let parsed: serde_json::Value = serde_norway::from_str(&yaml).unwrap();
    assert_eq!(parsed["Config"]["minmax_damage"]["min"], 12.0);
    assert_eq!(parsed["Config"]["minmax_damage"]["max"], 20.0);
    assert_eq!(parsed["Config"]["position"]["z"], 3.0);
    assert_eq!(parsed["Config"]["offset"]["x"], 0.0);
    assert_eq!(parsed["Config"]["offset"]["y"], 1.5);
    assert_eq!(parsed["Config"]["offset"]["z"], 0.2);
    assert_eq!(parsed["Config"]["size"]["x"], 32.0);
    assert_eq!(parsed["Config"]["size"]["y"], 32.0);
    assert!(parsed["Config"]["size"].get("z").is_none());
    assert_eq!(parsed["Config"]["ranges"][0]["min"], 1.0);
    assert_eq!(parsed["Config"]["ranges"][1]["max"], 4.0);
    assert_eq!(parsed["Config"]["note"], "__YTL_RANGE_0__");
}

#[test]
fn yaml_serializes_multiline_strings_as_block_literals() {
    let text = concat!(
        "Config:\n",
        "    motd \"\n",
        "        Welcome\n",
        "        Line 2\n",
        "    \"\n",
        "    c[\n",
        "        1,\n",
        "        2,\n",
        "    ]\n",
    );
    let doc = resolve(&parse(text), None).unwrap();
    let yaml = to_yaml_string(&doc).unwrap();
    let parsed: serde_json::Value = serde_norway::from_str(&yaml).unwrap();

    assert!(yaml.contains("motd: |"), "unexpected yaml:\n{yaml}");
    assert_eq!(parsed["Config"]["motd"], "Welcome\nLine 2");
    assert_eq!(parsed["Config"]["c"], serde_json::json!([1, 2]));
}

#[test]
fn yaml_export_includes_realm() {
    let text = concat!(
        "Hero:\n",
        "    health 10\n",
        "    Realm \"prod\":\n",
        "        health 50\n",
    );
    let doc = resolve(&parse(text), Some("prod")).unwrap();
    let yaml = to_yaml_string(&doc).unwrap();
    let parsed: serde_json::Value = serde_norway::from_str(&yaml).unwrap();

    assert_eq!(parsed["Hero"]["health"], 50);
}
