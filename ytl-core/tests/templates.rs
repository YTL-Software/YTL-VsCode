use tower_lsp_server::ls_types::{Diagnostic, DiagnosticSeverity, Position, Uri};
use ytl_core::cst_parser::parse_to_cst;
use ytl_core::cst_validator::validate;
use ytl_core::export::json::to_json_value;
use ytl_core::lexer::tokenize;
use ytl_core::locales::load_locale;
use ytl_core::model::ResolvedValue;
use ytl_core::resolver::{resolve, resolve_with_base_dir};
use ytl_core::syntax::SyntaxNode;
use ytl_core::templates::{collect_templates, expand_call, find_calls};

fn validate_text(text: &str) -> Vec<Diagnostic> {
    let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
    let uri: Uri = "file:///tmp/templates.ytl".parse().unwrap();
    validate(&cst, text, &uri, None, &load_locale("en"))
}

fn count(diagnostics: &[Diagnostic], severity: DiagnosticSeverity) -> usize {
    diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Some(severity))
        .count()
}

fn messages(diagnostics: &[Diagnostic]) -> String {
    diagnostics
        .iter()
        .map(|diagnostic| diagnostic.message.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn position_to_offset(text: &str, position: Position) -> usize {
    let mut line = 0u32;
    let mut line_start = 0usize;
    for (idx, ch) in text.char_indices() {
        if line == position.line {
            break;
        }
        if ch == '\n' {
            line += 1;
            line_start = idx + 1;
        }
    }
    let line_end = text[line_start..]
        .find('\n')
        .map_or(text.len(), |index| line_start + index);
    let line_text = text[line_start..line_end]
        .strip_suffix('\r')
        .unwrap_or(&text[line_start..line_end]);
    let mut utf16 = 0u32;
    for (idx, ch) in line_text.char_indices() {
        if utf16 >= position.character {
            return line_start + idx;
        }
        utf16 += ch.len_utf16() as u32;
    }
    line_end
}

fn diagnostic_offsets(text: &str, diagnostic: &Diagnostic) -> (usize, usize) {
    (
        position_to_offset(text, diagnostic.range.start),
        position_to_offset(text, diagnostic.range.end),
    )
}

#[test]
fn template_declaration_is_not_validated_as_a_block() {
    let text = "Template Sword(name > string, dmg > int):\n    name name\n    damage dmg\n\nIronSword: Sword(\"Iron Sword\", 5)\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "template declarations and expanded plain fields must be valid:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn expands_typed_fields_and_reports_security_warnings() {
    let text = "Template Net(host > cidr):\n    net > cidr host\n\nS: Net(0.0.0.0/0)\n";
    let diagnostics = validate_text(text);
    assert!(
        count(&diagnostics, DiagnosticSeverity::WARNING) >= 1,
        "expanded cidr field must be checked:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn local_allow_in_template_body_suppresses_generated_warning() {
    let text = "Template Net(host > cidr):\n    #allow<security.cidr>\n    net > cidr host\n\nS: Net(0.0.0.0/0)\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::WARNING),
        0,
        "template body allow must cover expanded fields:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn document_level_allow_suppresses_template_generated_warning() {
    let text = "#allow<security.*>\nTemplate Net(host > cidr):\n    net > cidr host\n\nS: Net(0.0.0.0/0)\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::WARNING),
        0,
        "document-level allow must cover generated fields:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn unknown_template_is_an_error() {
    let text = "S: Missing(1)\n";
    let diagnostics = validate_text(text);
    assert!(
        messages(&diagnostics).contains("unknown template"),
        "unknown template must be reported:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn arity_mismatch_is_an_error() {
    let text = "Template A(x > int, y > int):\n    value x\n\nS: A(1)\n";
    let diagnostics = validate_text(text);
    assert!(
        messages(&diagnostics).contains("argument"),
        "arity mismatch must be reported:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn cyclic_template_is_an_error() {
    let text = "Template A(x > int):\n    value x\n    Next: B(x)\n\nTemplate B(y > int):\n    value y\n    Next: A(y)\n\nS: A(1)\n";
    let diagnostics = validate_text(text);
    assert!(
        messages(&diagnostics).contains("cyclic"),
        "template cycle must be reported:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn multiline_calls_with_trailing_comma_validate_generated_fields() {
    let text = "Template CreateSword(\n    sword_name > string,\n    min_dmg > int,\n    max_dmg > int,\n    rarity > string,\n):\n    name sword_name\n    damage min_dmg~max_dmg\n    rarity rarity\n\nCxs: CreateSword(\n    \"Iron Sword\",\n    5,\n    10,\n    \"common\",\n)\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "multiline calls must parse and expand cleanly:\n{}",
        messages(&diagnostics)
    );

    let invalid =
        "Template Net(host > cidr):\n    net > cidr host\n\nCxs: Net(\n    0.0.0.0/0,\n)\n";
    let diagnostics = validate_text(invalid);
    assert!(
        count(&diagnostics, DiagnosticSeverity::WARNING) >= 1,
        "multiline arguments must still be validated:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn multiline_calls_with_opening_parenthesis_on_next_line_expand_and_export_in_both_layouts() {
    let prefix = "Template Sword(Damage > range, Crit_chance > percentage, Crit_damage > percentage, Rarity > string, Ability > bool, Stackable > bool):\n    minmax_damage Damage\n    crit_chance Crit_chance\n    crit_damage Crit_damage\n    rarity Rarity\n    ability Ability\n    stackable Stackable\n\n";
    let layouts = [
        "IronSword: Sword\n    (100~125,\n    30%, 45%,\n    \"Common\",\n    @true,\n    @true\n    )\n",
        "IronSword: Sword\n    (100~125, 30%, 45%,\n    \"Common\", @true,\n    @true\n    )\n",
    ];

    for layout in layouts {
        let text = format!("{prefix}{layout}");
        let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(&text)));
        assert_eq!(cst.text().to_string(), text, "CST must remain lossless");

        let calls = find_calls(&cst);
        assert_eq!(calls.len(), 1, "call must be detected for layout:\n{layout}");
        assert_eq!(calls[0].block_name, "IronSword");
        assert_eq!(calls[0].template_name, "Sword");
        assert_eq!(
            calls[0].args,
            ["100~125", "30%", "45%", "\"Common\"", "@true", "@true"]
        );

        let diagnostics = validate_text(&text);
        assert_eq!(
            count(&diagnostics, DiagnosticSeverity::ERROR),
            0,
            "call must validate:\n{}\n{layout}",
            messages(&diagnostics)
        );

        let doc = resolve(&cst, None).unwrap();
        let block = doc.root["IronSword"].as_block().unwrap();
        assert_eq!(
            block["minmax_damage"].value,
            ResolvedValue::Range {
                min: 100.0,
                max: 125.0
            }
        );
        assert_eq!(block["crit_chance"].value, ResolvedValue::Percentage(30.0));
        assert_eq!(block["crit_damage"].value, ResolvedValue::Percentage(45.0));
        assert_eq!(block["rarity"].value, ResolvedValue::String("Common".into()));
        assert_eq!(block["ability"].value, ResolvedValue::Bool(true));
        assert_eq!(block["stackable"].value, ResolvedValue::Bool(true));

        let json = to_json_value(&doc).unwrap();
        let exported = &json["IronSword"];
        assert_eq!(exported["minmax_damage"]["min"].as_f64(), Some(100.0));
        assert_eq!(exported["minmax_damage"]["max"].as_f64(), Some(125.0));
        assert_eq!(exported["crit_chance"].as_f64(), Some(30.0));
        assert_eq!(exported["crit_damage"].as_f64(), Some(45.0));
        assert_eq!(exported["rarity"].as_str(), Some("Common"));
        assert_eq!(exported["ability"].as_bool(), Some(true));
        assert_eq!(exported["stackable"].as_bool(), Some(true));
    }
}

#[test]
fn nested_calls_in_template_bodies_are_only_validated_when_expanded() {
    let text = "Template Inner(host > ipv4):\n    host > ipv4 host\n\nTemplate Outer(host > ipv4):\n    Inner: Inner(host)\n\nS: Outer(1.2.3.4)\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "parameter placeholders must not be validated at the declaration site:\n{}",
        messages(&diagnostics)
    );

    let invalid = "Template Inner(host > ipv4):\n    host > ipv4 host\n\nTemplate Outer(host > ipv4):\n    Inner: Inner(host)\n\nS: Outer(not-an-ip)\n";
    let diagnostics = validate_text(invalid);
    assert!(
        count(&diagnostics, DiagnosticSeverity::ERROR) >= 1,
        "invalid actual argument must be caught after expansion:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn duplicate_template_signature_is_an_error() {
    let text = "Template A(x > int):\n    value x\n\nTemplate A(y > int):\n    value y\n";
    let diagnostics = validate_text(text);
    assert!(
        messages(&diagnostics).contains("duplicate template"),
        "duplicate template signature must be reported:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn overloaded_templates_are_allowed_and_selected_by_arity() {
    let text = "Template A(x > int):\n    value x\n\nTemplate A(x > int, y > int):\n    range x~y\n\nS: A(1, 2)\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "overloads must not be reported as duplicate declarations:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn missing_parameter_type_is_an_error() {
    let text = "Template Foo(x):\n    value x\n\nS: Foo(1)\n";
    let diagnostics = validate_text(text);
    assert!(
        messages(&diagnostics).contains("explicit type")
            || messages(&diagnostics).contains("template parameter type is required"),
        "missing parameter type must be an error:\n{}",
        messages(&diagnostics)
    );
    assert!(count(&diagnostics, DiagnosticSeverity::ERROR) >= 1);
}

#[test]
fn mismatched_argument_type_is_an_error() {
    let text = "Template WebNode(ip > ipv4):\n    address ip\n\nNode: WebNode(\"not-an-ip\")\n";
    let diagnostics = validate_text(text);
    assert!(
        messages(&diagnostics).contains("type mismatch")
            || messages(&diagnostics).contains("argument type mismatch"),
        "argument type mismatch must be an error:\n{}",
        messages(&diagnostics)
    );
    assert!(count(&diagnostics, DiagnosticSeverity::ERROR) >= 1);
}

#[test]
fn inherited_parameter_type_runs_security_checks_without_body_annotation() {
    let text = "Template Net(host > cidr):\n    net host\n\nS: Net(0.0.0.0/0)\n";
    let diagnostics = validate_text(text);
    assert!(
        count(&diagnostics, DiagnosticSeverity::WARNING) >= 1,
        "inherited cidr type must trigger security checks in the body:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn inherited_security_warning_points_exactly_at_the_argument() {
    let text = "Template Connect(ip > ipv4):\n    address ip\n\nC: Connect(0.0.0.0)\n";
    let diagnostics = validate_text(text);
    let warnings: Vec<&Diagnostic> = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Some(DiagnosticSeverity::WARNING))
        .collect();
    assert!(
        !warnings.is_empty(),
        "inherited ipv4 security check must produce a warning:\n{}",
        messages(&diagnostics)
    );

    let arg_start = text.find("0.0.0.0").expect("argument present");
    let arg_end = arg_start + "0.0.0.0".len();
    assert!(
        warnings
            .iter()
            .any(|diagnostic| diagnostic_offsets(text, diagnostic) == (arg_start, arg_end)),
        "warning must underline the argument 0.0.0.0, got: {:?}",
        warnings
            .iter()
            .map(|diagnostic| (
                diagnostic_offsets(text, diagnostic),
                text.get(
                    diagnostic_offsets(text, diagnostic).0..diagnostic_offsets(text, diagnostic).1
                )
                .unwrap_or("")
                .to_string()
            ))
            .collect::<Vec<_>>()
    );
}

#[test]
fn overload_mismatch_message_is_short_and_spans_the_call() {
    let text = "Template MatchFail(x > int):\n    v x\n\nTemplate MatchFail(x > int, y > int):\n    range x~y\n\nFailCall: MatchFail(1, 2, 3)\n";
    let diagnostics = validate_text(text);
    let error = diagnostics
        .iter()
        .find(|diagnostic| {
            diagnostic.severity == Some(DiagnosticSeverity::ERROR)
                && diagnostic.message.contains("MatchFail")
        })
        .unwrap_or_else(|| panic!("expected overload error:\n{}", messages(&diagnostics)));

    assert!(
        error.message.contains("does not accept 3 argument"),
        "message must be short and state the argument count: {}",
        error.message
    );
    assert!(
        !error.message.contains("No overload of template"),
        "message must not repeat the same idea twice: {}",
        error.message
    );

    let call_start = text.find("MatchFail(1, 2, 3)").expect("call present");
    let call_end = call_start + "MatchFail(1, 2, 3)".len();
    assert_eq!(
        diagnostic_offsets(text, error),
        (call_start, call_end),
        "error must underline the whole call expression"
    );
}

#[test]
fn empty_template_bodies_are_reported_with_blank_lines_and_comments() {
    let text = "Template EmptyWithParams(a > string, b > int):\n\n    # body intentionally empty\n\n\nTemplate EmptyNoParams():\n    // still empty\n\n";
    let diagnostics = validate_text(text);

    let with_params = diagnostics
        .iter()
        .find(|diagnostic| {
            diagnostic.message.contains("EmptyWithParams") && diagnostic.message.contains("empty")
        })
        .unwrap_or_else(|| {
            panic!(
                "empty template with params must be reported:\n{}",
                messages(&diagnostics)
            )
        });
    assert_eq!(
        with_params.severity,
        Some(DiagnosticSeverity::ERROR),
        "empty template with params must be an ERROR"
    );

    let no_params = diagnostics
        .iter()
        .find(|diagnostic| {
            diagnostic.message.contains("EmptyNoParams") && diagnostic.message.contains("empty")
        })
        .unwrap_or_else(|| {
            panic!(
                "empty template without params must be reported:\n{}",
                messages(&diagnostics)
            )
        });
    assert_eq!(
        no_params.severity,
        Some(DiagnosticSeverity::WARNING),
        "empty template without params must be a WARNING"
    );
}

#[test]
fn template_range_parameter_substitutes_whole_range_and_bounds() {
    let text = "Template MatchFail(x~y > range):\n    span x~y\n    low x\n    high y\n\nC: MatchFail(1~2)\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "a valid range argument must not produce errors:\n{}",
        messages(&diagnostics)
    );

    let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
    let templates = collect_templates(&cst);
    let call = find_calls(&cst)
        .into_iter()
        .find(|call| call.template_name == "MatchFail")
        .expect("template call present");
    let fields = expand_call(&call, &templates).expect("template expands");

    let field = |name: &str| {
        fields
            .iter()
            .find(|field| field.name == name)
            .unwrap_or_else(|| panic!("field {name} was expanded"))
    };
    assert_eq!(field("span").values, vec!["1~2".to_string()]);
    assert_eq!(field("low").values, vec!["1".to_string()]);
    assert_eq!(field("high").values, vec!["2".to_string()]);
}

#[test]
fn template_range_parameter_allows_equal_bounds() {
    let text = "Template MatchFail(x~y > range):\n    range x~y\n\nC: MatchFail(1~1)\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "1~1 must be a valid range:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn template_range_parameter_rejects_reversed_bounds_at_the_argument() {
    let text = "Template MatchFail(x~y > range):\n    range x~y\n\nFailCall: MatchFail(2~1)\n";
    let diagnostics = validate_text(text);
    let error = diagnostics
        .iter()
        .find(|diagnostic| {
            diagnostic.severity == Some(DiagnosticSeverity::ERROR)
                && (diagnostic.message.contains("invalid range")
                    || diagnostic.message.contains("некорректный диапазон"))
        })
        .unwrap_or_else(|| panic!("2~1 must be an invalid range:\n{}", messages(&diagnostics)));

    let arg_start = text.find("2~1").expect("argument present");
    let arg_end = arg_start + "2~1".len();
    assert_eq!(
        diagnostic_offsets(text, error),
        (arg_start, arg_end),
        "range error must underline the argument 2~1"
    );
}

#[test]
fn plain_reversed_range_is_an_error_at_the_literal() {
    let text = "Thing:\n    damage 10~5\n";
    let diagnostics = validate_text(text);
    let error = diagnostics
        .iter()
        .find(|diagnostic| {
            diagnostic.severity == Some(DiagnosticSeverity::ERROR)
                && (diagnostic.message.contains("invalid range")
                    || diagnostic.message.contains("некорректный диапазон"))
        })
        .unwrap_or_else(|| {
            panic!(
                "plain 10~5 must be an invalid range:\n{}",
                messages(&diagnostics)
            )
        });

    let literal_start = text.find("10~5").expect("literal present");
    let literal_end = literal_start + "10~5".len();
    assert_eq!(
        diagnostic_offsets(text, error),
        (literal_start, literal_end),
        "plain range error must underline the literal 10~5"
    );
}

#[test]
fn plain_equal_range_is_accepted() {
    let text = "Thing:\n    damage 1~1\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "plain 1~1 must be accepted:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn composite_port_types_are_valid_in_template_parameters_and_calls() {
    let text = "Template Endpoint(ip > ipv4.port, ip6 > ipv6.port, net > cidr.port, p > port):\n    address ip\n    address6 ip6\n    network net\n    port p\n\nC: Endpoint(1.1.1.1:8080, [2001:db8::1]:8080, 192.168.1.0/24:8080, 8080)\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "composite port types must validate in template declarations and calls:\n{}",
        messages(&diagnostics)
    );
    assert!(
        !messages(&diagnostics).contains("missing value"),
        "template parameter `name > type` must not require a value:\n{}",
        messages(&diagnostics)
    );

    let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
    let templates = collect_templates(&cst);
    let info = &templates["Endpoint"][0];
    assert_eq!(
        info.param_types,
        vec![
            Some("ipv4.port".to_string()),
            Some("ipv6.port".to_string()),
            Some("cidr.port".to_string()),
            Some("port".to_string()),
        ]
    );
}

#[test]
fn composite_port_types_reject_invalid_template_arguments() {
    for (param_type, bad_value) in [
        ("ipv4.port", "1.1.1.1"),
        ("ipv6.port", "2001:db8::1"),
        ("cidr.port", "192.168.1.0/24"),
        ("port", "70000"),
    ] {
        let text =
            format!("Template C(ip > {param_type}):\n    address ip\n\nCall: C({bad_value})\n");
        let diagnostics = validate_text(&text);
        assert!(
            count(&diagnostics, DiagnosticSeverity::ERROR) >= 1,
            "{param_type} must reject {bad_value}:\n{}",
            messages(&diagnostics)
        );
    }
}

#[test]
fn percentage_template_parameter_accepts_and_rejects_arguments() {
    let valid = "Template Loot(chance > percentage):\n    chance chance\n\nDrop: Loot(12%)\n";
    let diagnostics = validate_text(valid);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "percentage template arguments must be accepted:\n{}",
        messages(&diagnostics)
    );

    for bad_value in ["12", "abc%", "NaN%", "inf%"] {
        let text = format!(
            "Template Loot(chance > percentage):\n    chance chance\n\nDrop: Loot({bad_value})\n"
        );
        let diagnostics = validate_text(&text);
        assert!(
            count(&diagnostics, DiagnosticSeverity::ERROR) >= 1,
            "percentage must reject {bad_value}:\n{}",
            messages(&diagnostics)
        );
    }
}

#[test]
fn template_parameter_type_does_not_require_a_value_in_the_header() {
    let text = "Template C(ip > ipv4.port):\n    address ip\n";
    let diagnostics = validate_text(text);
    assert!(
        !messages(&diagnostics).contains("missing value"),
        "parameter header `ip > ipv4.port` must not be reported as a missing-value field:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn incomplete_template_header_without_colon_reports_missing_colon() {
    let text = "Template c(ip > ipv4.port)\n";
    let diagnostics = validate_text(text);
    let all_messages = messages(&diagnostics);
    assert!(
        all_messages.contains("Missing ':' after Template header"),
        "missing colon after Template header must be reported:\n{all_messages}"
    );
    assert!(
        !all_messages.contains("missing value"),
        "an incomplete Template header must not be reported as a missing-value field:\n{all_messages}"
    );
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        1,
        "only the missing-colon header error should be reported:\n{all_messages}"
    );

    let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(text)));
    let templates = collect_templates(&cst);
    let info = &templates["c"][0];
    assert_eq!(info.param_types, vec![Some("ipv4.port".to_string())]);
}

#[test]
fn complete_template_header_with_colon_has_no_missing_colon_error() {
    let text = "Template c(ip > ipv4.port):\n    address ip\n\nC: c(1.1.1.1:8080)\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "a complete Template header with ':' must be valid:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn bare_booleans_require_at_prefix_in_fields_arrays_and_templates() {
    let valid = "Config:\n    enabled @true\n    disabled @false\n    flags [@true, @false]\n    text \"true\"\n";
    let diagnostics = validate_text(valid);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "prefixed booleans and quoted text must be valid:\n{}",
        messages(&diagnostics)
    );

    let invalid = "Config:\n    enabled true\n    flags [false, @true]\n";
    let diagnostics = validate_text(invalid);
    let errors: Vec<&Diagnostic> = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Some(DiagnosticSeverity::ERROR))
        .collect();
    assert_eq!(
        errors.len(),
        2,
        "both bare booleans must be reported:\n{}",
        messages(&diagnostics)
    );
    assert!(
        errors
            .iter()
            .all(|error| error.message.contains("must use '@'")),
        "bare booleans must explain the '@' prefix:\n{}",
        messages(&diagnostics)
    );
    for (diagnostic, literal) in errors.iter().zip(["true", "false"]) {
        let start = invalid.find(literal).expect("literal present");
        assert_eq!(
            diagnostic_offsets(invalid, diagnostic),
            (start, start + literal.len()),
            "diagnostic must point at the bare boolean"
        );
    }

    let call = "Template Toggle(enabled > bool):\n    enabled enabled\n\nC: Toggle(false)\n";
    let diagnostics = validate_text(call);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        1,
        "a bare template argument must produce the dedicated boolean error only:\n{}",
        messages(&diagnostics)
    );
    assert!(messages(&diagnostics).contains("must use '@'"));
}

#[test]
fn vec_template_types_accept_nested_vector_arguments_and_validate_arity() {
    let valid = "Template Aim(offset > vec2, normal > vec3):\n    offset offset\n    normal normal\n\nC: Aim((0, 5), (0, 0, 1))\n";
    let diagnostics = validate_text(valid);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "vec2/vec3 arguments must be parsed as nested call arguments:\n{}",
        messages(&diagnostics)
    );

    for bad in ["(0)", "(0, 5, 1)", "(0, NaN)", "(0, inf)"] {
        let text = format!(
            "Template Aim(offset > vec2):\n    offset offset\n\nC: Aim({bad})\n"
        );
        let diagnostics = validate_text(&text);
        assert!(
            count(&diagnostics, DiagnosticSeverity::ERROR) >= 1,
            "vec2 must reject {bad}:\n{}",
            messages(&diagnostics)
        );
    }

    let spaces = "Template Aim(offset > vec2):\n    offset offset\n\nC: Aim((0 5))\n";
    let diagnostics = validate_text(spaces);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "vec2 accepts whitespace-separated finite components:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn unknown_template_parameter_types_are_reported() {
    for bad in ["var", "rgba", "bogus"] {
        let text = format!("Template Bad(x > {bad}):\n    value x\n\nC: Bad(1)\n");
        let diagnostics = validate_text(&text);
        let unknown = diagnostics.iter().any(|diagnostic| {
            diagnostic.severity == Some(DiagnosticSeverity::ERROR)
                && diagnostic.message.contains("unknown template parameter type")
                && diagnostic.message.contains(bad)
        });
        assert!(
            unknown,
            "template type {bad} must be reported as unknown:\n{}",
            messages(&diagnostics)
        );
    }
}

#[test]
fn email_template_parameter_accepts_email_argument() {
    let text = "Template Contact(email > email):\n    contact email\n\nC: Contact(user@example.com)\n";
    let diagnostics = validate_text(text);
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "email must be available as a template parameter type:\n{}",
        messages(&diagnostics)
    );
}

#[test]
fn templates_from_includes_are_validated_and_resolved() {
    let unique = format!(
        "ytl-template-include-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let workspace = std::env::temp_dir().join(unique);
    let dir = workspace.join("subfolder");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("Template.ytl"),
        "Template Sword(Damage > range, Crit_chance > percentage, Crit_damage > percentage, Rarity > string, Ability > bool):\n    minmax_damage Damage\n    crit_chance Crit_chance\n    crit_damage Crit_damage\n    rarity Rarity\n    ability Ability\n",
    )
    .unwrap();
    let main_text = "Include Template.ytl\n\nIronSword: Sword(100~125, 30%, 45%, \"Common\", @true)\n";
    let main_path = dir.join("main.ytl");
    std::fs::write(&main_path, main_text).unwrap();
    let uri = Uri::from_file_path(&main_path).unwrap();

    let cst = SyntaxNode::new_root(parse_to_cst(&tokenize(main_text)));
    let diagnostics = validate(&cst, main_text, &uri, Some(&workspace), &load_locale("en"));
    assert_eq!(
        count(&diagnostics, DiagnosticSeverity::ERROR),
        0,
        "templates declared in an include next to a nested document must be visible:\n{}",
        messages(&diagnostics)
    );

    let doc = resolve_with_base_dir(&cst, None, &dir).unwrap();
    let block = doc.root["IronSword"].as_block().unwrap();
    assert_eq!(
        block["minmax_damage"].value,
        ResolvedValue::Range {
            min: 100.0,
            max: 125.0
        }
    );
    assert_eq!(block["crit_chance"].value, ResolvedValue::Percentage(30.0));
    assert_eq!(block["rarity"].value, ResolvedValue::String("Common".into()));
    assert_eq!(block["ability"].value, ResolvedValue::Bool(true));

    let _ = std::fs::remove_dir_all(&workspace);
}
