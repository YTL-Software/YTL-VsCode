//! Stress tests for the YTL file format itself: lexer, CST parser, validator,
//! locales and the UTF-8 reader. Every input must be handled without panics
//! and the lexer/parser must preserve the original bytes of a &str.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use tower_lsp_server::ls_types::{Diagnostic, DiagnosticSeverity, Uri};

use ytl_core::cst_parser::parse_to_cst;
use ytl_core::cst_validator::validate;
use ytl_core::lexer::tokenize;
use ytl_core::locales::load_locale;
use ytl_core::syntax::{SyntaxNode, YtlKind};
use ytl_core::utils::read_ytl_file;

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("stress")
        .join("fixtures")
        .join(name)
}

fn fixture(name: &str) -> String {
    let path = fixture_path(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read fixture {}: {err}", path.display()))
}

fn test_uri() -> Uri {
    "file:///ytl-core/tests/stress/fixtures/document.ytl"
        .parse()
        .expect("static file URI must be valid")
}

fn parse(text: &str) -> SyntaxNode {
    SyntaxNode::new_root(parse_to_cst(&tokenize(text)))
}

fn validate_text(text: &str, locale: &ytl_core::locales::Locale) -> Vec<Diagnostic> {
    let cst = parse(text);
    validate(&cst, text, &test_uri(), None, locale)
}

fn token_text(text: &str) -> String {
    tokenize(text)
        .into_iter()
        .map(|token| token.text)
        .collect::<String>()
}

fn block_names(cst: &SyntaxNode) -> Vec<String> {
    cst.descendants()
        .flat_map(|node| node.children_with_tokens())
        .filter_map(|el| el.into_token())
        .filter(|token| token.kind() == YtlKind::BlockName)
        .map(|token| token.text().trim().to_string())
        .collect()
}

fn field_count(cst: &SyntaxNode) -> usize {
    cst.descendants()
        .filter(|node| node.kind() == YtlKind::Field)
        .count()
}

fn error_messages(diagnostics: &[Diagnostic]) -> Vec<&str> {
    diagnostics
        .iter()
        .filter(|diag| diag.severity == Some(DiagnosticSeverity::ERROR))
        .map(|diag| diag.message.as_str())
        .collect()
}

fn run_pipeline(text: &str, locale: &ytl_core::locales::Locale) {
    let tokens = tokenize(text);
    let joined: String = tokens.iter().map(|token| token.text.as_str()).collect();
    assert_eq!(joined, text, "lexer must be lossless");

    let green = parse_to_cst(&tokens);
    let cst = SyntaxNode::new_root(green);
    assert_eq!(
        cst.text().to_string(),
        text,
        "CST parser must preserve every byte"
    );

    let diagnostics = validate(&cst, text, &test_uri(), None, locale);
    for diag in diagnostics {
        let _ = diag.range;
    }
}

#[test]
fn valid_complex_fixture_is_lossless_and_reports_no_errors() {
    let locale = load_locale("en");
    let text = fixture("valid_complex.ytl");

    assert!(
        !text.is_empty(),
        "valid_complex.ytl must contain a non-trivial document"
    );

    let tokens = tokenize(&text);
    assert!(tokens.len() > 100, "expected a large token stream");
    assert_eq!(token_text(&text), text, "lexer must be lossless");

    let cst = parse(&text);
    assert_eq!(
        cst.text().to_string(),
        text,
        "CST parser must preserve every byte"
    );

    let names = block_names(&cst);
    for expected in [
        "Server", "Warrior", "Boss", "Goblin", "Bat", "Slime", "Ooze", "nested", "level2",
        "level3", "level4", "level5",
    ] {
        assert!(
            names.iter().any(|name| name == expected),
            "expected block {expected:?} in {names:?}"
        );
    }

    assert!(
        field_count(&cst) >= 40,
        "valid_complex.ytl should exercise many fields, found {}",
        field_count(&cst)
    );

    let diagnostics = validate_text(&text, &locale);
    let errors = error_messages(&diagnostics);
    assert!(
        errors.is_empty(),
        "valid_complex.ytl must not produce ERROR diagnostics:\n{errors:#?}"
    );
}

#[test]
fn ssrf_payload_fixture_survives_full_pipeline_and_is_flagged() {
    let locale = load_locale("en");
    let text = fixture("ssrf_payloads.ytl");

    assert_eq!(token_text(&text), text, "lexer must be lossless");
    let cst = parse(&text);
    assert_eq!(
        cst.text().to_string(),
        text,
        "CST parser must preserve every byte"
    );

    let diagnostics = validate_text(&text, &locale);
    assert!(
        !diagnostics.is_empty(),
        "hostile URL/IP fixture must produce diagnostics"
    );
    assert!(
        diagnostics.len() >= 10,
        "expected many diagnostics for the hostile fixture, got {}",
        diagnostics.len()
    );
}

#[test]
fn malformed_fixture_reports_diagnostics_and_preserves_bytes() {
    let locale = load_locale("en");
    let text = fixture("malformed_stress.ytl")
        .replace("\r\n", "\n")
        .replacen('\n', "\r\n", 3);

    assert!(
        text.starts_with('\u{FEFF}'),
        "malformed fixture must start with a UTF-8 BOM"
    );
    let crlf = text.matches("\r\n").count();
    let lf = text.matches('\n').count();
    assert!(crlf > 0, "malformed fixture must contain CRLF lines");
    assert!(
        lf > crlf,
        "malformed fixture must mix CRLF and LF (lf={lf}, crlf={crlf})"
    );

    assert_eq!(token_text(&text), text, "lexer must be lossless");
    let cst = parse(&text);
    assert_eq!(
        cst.text().to_string(),
        text,
        "CST parser must preserve every byte, including BOM and CRLF"
    );

    let diagnostics = validate_text(&text, &locale);
    let errors = error_messages(&diagnostics);
    assert!(
        errors.len() >= 5,
        "malformed fixture must report several errors, got {errors:#?}"
    );
}

#[test]
fn generated_security_corpus_is_lossless_and_never_panics() {
    let locale = load_locale("en");
    for name in [
        "01_security_and_metadata_leaks.ytl",
        "02_allow_directives_and_overrides.ytl",
        "03_unicode_regex_and_parser_stress.ytl",
        "04_syntax_and_type_errors.ytl",
    ] {
        let text = fixture(name);
        let lines = text.lines().count();
        assert!(
            (300..=400).contains(&lines),
            "{name} must contain 300-400 lines, got {lines}"
        );

        assert_eq!(token_text(&text), text, "{name}: lexer must be lossless");
        let cst = parse(&text);
        assert_eq!(
            cst.text().to_string(),
            text,
            "{name}: CST parser must preserve every byte"
        );

        let result = catch_unwind(AssertUnwindSafe(|| validate_text(&text, &locale)));
        let diagnostics = result.unwrap_or_else(|_| panic!("{name}: validator panicked"));
        let errors = error_messages(&diagnostics);

        if name.starts_with("01") || name.starts_with("02") {
            assert!(
                errors.is_empty(),
                "{name} must contain valid values only, got errors: {errors:#?}"
            );
        }
        if name.starts_with("04") {
            assert!(
                errors.len() >= 20,
                "{name} must provoke many errors, got {}",
                errors.len()
            );
        }
    }
}

#[test]
fn multi_declaration_parent_tails_are_lossless() {
    let locale = load_locale("en");
    for text in [
        "A, B{Base}:   \n    value 1\n",
        "A, B{Base}   :\n    value 1\n",
        "A, B{Base}\t/* gap */\t:\n    value 1\n",
        "A, B{Base:\n    value 1\n",
        "A, B{Base: tail text\n    value 1\n",
        "A, B{Base}:\n    value 1\n",
    ] {
        let tokens = tokenize(text);
        let joined: String = tokens.iter().map(|token| token.text.as_str()).collect();
        assert_eq!(joined, text, "lexer must be lossless for {text:?}");

        let cst = parse(text);
        assert_eq!(
            cst.text().to_string(),
            text,
            "multi-declaration tail must be preserved for {text:?}"
        );

        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = validate(&cst, text, &test_uri(), None, &locale);
        }));
        assert!(result.is_ok(), "validator panicked on {text:?}");
    }
}

#[test]
fn locale_files_survive_the_same_pipeline() {
    let en = load_locale("en");
    let ru = load_locale("ru");
    assert!(!en.block_empty_name.is_empty());
    assert!(!ru.block_empty_name.is_empty());

    for path in [
        Path::new(env!("CARGO_MANIFEST_DIR")).join("locales/en.ytl"),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("locales/ru.ytl"),
    ] {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        let cst = parse(&text);
        assert_eq!(
            cst.text().to_string(),
            text,
            "locale {} must survive the CST parser",
            path.display()
        );
        let diagnostics = validate(&cst, &text, &test_uri(), None, &en);
        for diag in diagnostics {
            let _ = diag.range;
        }
    }
}

#[test]
fn invalid_utf8_and_random_bytes_are_rejected_or_lossily_parsed() {
    let locale = load_locale("en");

    let invalid_sequences: &[&[u8]] = &[
        &[0xF0, 0x28, 0x8C, 0x28], // invalid 4-byte sequence
        &[0xC3, 0x28],             // invalid 2-byte sequence
        &[0x80, 0x80, 0x80],       // lone continuation bytes
        &[0xFF, 0xFE, 0x00, 0x41], // not UTF-8 at all
    ];

    for bytes in invalid_sequences {
        assert!(
            std::str::from_utf8(bytes).is_err(),
            "test corpus must contain invalid UTF-8: {bytes:?}"
        );
        let lossy = String::from_utf8_lossy(bytes).into_owned();
        run_pipeline(&lossy, &locale);
    }

    let path = std::env::temp_dir().join(format!(
        "ytl_invalid_utf8_stress_{}.ytl",
        std::process::id()
    ));
    std::fs::write(&path, [0xF0, 0x28, 0x8C, 0x28]).expect("write invalid fixture");
    assert!(
        read_ytl_file(&path).is_none(),
        "read_ytl_file must reject invalid UTF-8 instead of panicking"
    );
    let _ = std::fs::remove_file(&path);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        assert!(n > 0);
        (self.next() % n as u64) as usize
    }
}

fn mutate(base: &str, rng: &mut Rng, alphabet: &[char]) -> String {
    let mut chars: Vec<char> = base.chars().collect();
    match rng.below(8) {
        0 if !chars.is_empty() => {
            let cut = rng.below(chars.len());
            chars.truncate(cut);
        }
        1 => {
            let at = rng.below(chars.len() + 1);
            chars.insert(at, alphabet[rng.below(alphabet.len())]);
        }
        2 if !chars.is_empty() => {
            let at = rng.below(chars.len());
            chars.remove(at);
        }
        3 if !chars.is_empty() => {
            let at = rng.below(chars.len());
            chars[at] = alphabet[rng.below(alphabet.len())];
        }
        4 => {
            let len = rng.below(256);
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                bytes.push((rng.next() & 0xff) as u8);
            }
            return String::from_utf8_lossy(&bytes).into_owned();
        }
        5 => {
            let at = rng.below(chars.len() + 1);
            let extra = alphabet[rng.below(alphabet.len())];
            chars.insert(at, extra);
            chars.insert(at, extra);
        }
        6 if chars.len() > 2 => {
            let start = rng.below(chars.len() - 1);
            let end = start + rng.below(chars.len() - start);
            chars.drain(start..end);
        }
        _ => {
            let suffix = alphabet[rng.below(alphabet.len())];
            chars.push(suffix);
        }
    }
    chars.into_iter().collect()
}

#[test]
fn mutation_fuzz_of_the_format_pipeline_never_panics() {
    let locale = load_locale("en");
    let seed = concat!(
        "Root{Base}:\n",
        "    Const port 8080\n",
        "    ip 10.0.0.1\n",
        "    ref *Root.ip\n",
        "    endpoint > url https://example.com/a?b=c#d\n",
        "    pattern y'^[a-z]+$'\n",
        "    deep:\n",
        "        deeper:\n",
        "            damage 13~30 // comment\n",
        "            flags [@true, @false]\n",
        "            text \"quoted { [ ( value ) ] }\"\n",
        "A, B{Base}:\n",
        "    value (1, 2, 3)\n",
        "    linked *Root.ip\n",
    );
    let alphabet: Vec<char> = "{}[]()<>:,.~%/\\@#$'\"_+-=0123456789abcXYZ \t\r\n"
        .chars()
        .chain(['\0', '\u{FEFF}', '\u{200B}', 'é', '€', '𝕏', '。', '①', '＠'])
        .collect();

    let mut rng = Rng(0xD1B5_4A32_D192_ED03);

    for iteration in 0..12_000usize {
        let input = if iteration % 5 == 0 {
            mutate(seed, &mut rng, &alphabet)
        } else if iteration % 17 == 0 {
            let len = rng.below(512);
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                bytes.push((rng.next() & 0xff) as u8);
            }
            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            let mut base = seed.to_string();
            for _ in 0..(rng.below(4) + 1) {
                base = mutate(&base, &mut rng, &alphabet);
            }
            base
        };

        let result = catch_unwind(AssertUnwindSafe(|| {
            run_pipeline(&input, &locale);
        }));
        assert!(
            result.is_ok(),
            "panic on iteration {iteration} with input: {input:?}"
        );
    }
}
