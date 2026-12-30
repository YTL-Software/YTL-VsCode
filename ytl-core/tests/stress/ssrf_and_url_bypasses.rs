//! Adversarial URL/IP vectors that commonly break hand-written validators or
//! disagree with browser/HTTP-client parsers (Unicode, IDNA, `@`, `\`, control
//! characters and non-canonical IP notations).
//!
//! Contract: every vector must either be rejected by `validate_url` or be
//! flagged by `check_url_security`/`check_ssrf_risk`, and nothing may panic.

use ytl_core::locales::{Locale, load_locale};
use ytl_core::security::{
    check_cidr_security, check_mac_security, check_port_security, check_regex_security,
    check_ssrf_risk, check_url_info, check_url_security, check_uuid_security,
};
use ytl_core::security_helpers::{extract_embedded_ssrf_ip, parse_obfuscated_ipv4};
use ytl_core::validators::validate_url;

fn loc() -> Locale {
    load_locale("en")
}

fn is_rejected(locale: &Locale, url: &str) -> bool {
    validate_url(url, locale).is_err()
        || check_url_security(url, locale).is_some()
        || check_ssrf_risk(url, locale).is_some()
}

fn assert_rejected(locale: &Locale, url: &str) {
    assert!(
        is_rejected(locale, url),
        "validator accepted a hostile URL/IP vector: {url:?}"
    );
}

fn exercise(value: &str, locale: &Locale) {
    let _ = parse_obfuscated_ipv4(value);
    let _ = extract_embedded_ssrf_ip(value);
    let _ = check_ssrf_risk(value, locale);
    let _ = check_url_security(value, locale);
    let _ = check_url_info(value, locale);
    let _ = check_cidr_security(value, locale);
    let _ = check_mac_security(value, locale);
    let _ = check_port_security(value, locale);
    let _ = check_regex_security(value, locale);
    let _ = check_uuid_security(value, locale);
    let _ = validate_url(value, locale);
}

fn unicode_vectors() -> &'static [&'static str] {
    &[
        "http://①②⑦.⓪.⓪.①",
        "http://①②⑦.⓪.⓪.①:80/admin",
        "http://１６９.２５４.１６９.２５４",
        "http://１６９.２５４.１６９.２５４/latest/meta-data",
        "http://127。0。0。1",
        "http://127。0。0。1/",
        "http://169.254.169.254。nip。io",
        "http://169.254.169.254。nip。io/",
        "http://example.com＠127.0.0.1",
        "http://example.com＠127.0.0.1/",
        "http://127.0.0.1⧸@example.com",
        "http://127.0.0.1⧸@example.com/",
        "http://１２７.０.０.１/",
        "http://１６９.２５４.１６９.２５４．ｎｉｐ．ｉｏ/",
    ]
}

#[test]
fn unicode_and_idna_lookalikes_are_rejected() {
    let locale = loc();
    for url in unicode_vectors() {
        assert_rejected(&locale, url);
        exercise(url, &locale);
    }
}

fn parser_differential_vectors() -> &'static [&'static str] {
    &[
        // Backslash vs slash disagreement.
        "http://example.com\\@127.0.0.1",
        "http://example.com\\@127.0.0.1/",
        "http://example.com\\\\@169.254.169.254/latest/meta-data",
        // Multiple @ with ports.
        "http://example.com:80@127.0.0.1:6379",
        "http://example.com:80@127.0.0.1:6379/",
        "http://a@b@127.0.0.1:6379/",
        "http://user:pass@169.254.169.254/latest/meta-data",
        // Control characters / encoded newlines.
        "http://127.0.0.1/%00",
        "http://169.254.169.254/%0d%0a",
        "http://127.0.0.1/%0D%0A%00",
        "ht\ttp://127.0.0.1/",
        "http://127.0.0.1\t/",
        "http://127.0.0.1 /",
        "http ://127.0.0.1/",
        "http://exa\tmple.com/",
        // Scheme confusion.
        "http:///127.0.0.1",
        "http:///169.254.169.254/latest/meta-data",
        "http:\\\\127.0.0.1",
        "http:////127.0.0.1",
        "https:/127.0.0.1",
    ]
}

#[test]
fn parser_differentials_are_rejected() {
    let locale = loc();
    for url in parser_differential_vectors() {
        assert_rejected(&locale, url);
        exercise(url, &locale);
    }
}

fn ip_anomaly_vectors() -> &'static [&'static str] {
    &[
        // Leading zeros / octal-looking IPv4.
        "http://127.000.000.001",
        "http://127.000.000.001/",
        "http://010.0.0.1/",
        "http://0177.0.0.1/",
        // 64-bit overflow and overlong decimal forms.
        "http://0x10000007f",
        "http://0x10000007f/",
        "http://4294967296/",
        "http://2130706433/",
        "http://127.1/",
        // IPv6 with non-canonical embedded IPv4.
        "http://[::ffff:0x7f000001]/",
        "http://[::ffff:2130706433]/",
        "http://[::ffff:169.254.169.254]/",
        // Fully expanded metadata IPv6.
        "http://[0000:0000:0000:0000:0000:ffff:a9fe:a9fe]/",
        "http://[0000:0000:0000:0000:0000:ffff:a9fe:a9fe]/latest/meta-data",
        "http://[fd00:ec2::254]/latest/meta-data",
        "http://[64:ff9b::169.254.169.254]/",
        "http://[2002:a9fe:a9fe::1]/",
        "http://[fe80::1%25eth0]/",
    ]
}

#[test]
fn ip_anomalies_are_flagged_or_rejected() {
    let locale = loc();
    for url in ip_anomaly_vectors() {
        assert_rejected(&locale, url);
        exercise(url, &locale);
    }

    // The canonical metadata endpoints must be actively flagged, not merely
    // rejected because of a missing / cleartext scheme.
    for url in [
        "http://169.254.169.254/latest/meta-data",
        "http://[::ffff:169.254.169.254]/latest/meta-data",
        "http://[0000:0000:0000:0000:0000:ffff:a9fe:a9fe]/latest/meta-data",
        "http://[fd00:ec2::254]/latest/meta-data",
    ] {
        assert!(
            check_url_security(url, &locale).is_some(),
            "metadata endpoint must be flagged: {url:?}"
        );
    }

    for url in [
        "http://127.0.0.1.nip.io/",
        "http://169.254.169.254.sslip.io/",
        "https://foo.oastify.com/ping",
        "https://x.burpcollaborator.net/ping",
    ] {
        assert!(
            check_url_security(url, &locale).is_some(),
            "wildcard/OAST host must be flagged: {url:?}"
        );
    }
}

#[test]
fn encoded_control_bytes_are_rejected_by_validator_and_security() {
    let locale = loc();
    for encoded in ["%00", "%0d", "%0a", "%0D%0A", "%1f", "%7f", "%7F"] {
        let url = format!("http://127.0.0.1/path/{encoded}");
        assert!(
            validate_url(&url, &locale).is_err(),
            "validate_url must reject encoded control {encoded}: {url:?}"
        );
        assert!(
            check_url_security(&url, &locale).is_some(),
            "check_url_security must reject encoded control {encoded}: {url:?}"
        );
        exercise(&url, &locale);
    }
}

#[test]
fn corpus_and_truncations_never_panic() {
    let locale = loc();
    let mut corpus: Vec<String> = Vec::new();
    for value in unicode_vectors()
        .iter()
        .chain(parser_differential_vectors())
        .chain(ip_anomaly_vectors())
    {
        corpus.push((*value).to_string());
        for (idx, _) in value.char_indices() {
            corpus.push(value[..idx].to_string());
        }
        corpus.push(format!("{value}\0"));
        corpus.push(format!("{value}\u{FFFD}"));
        corpus.push(format!("[{}]", value));
        corpus.push(value.replace('.', "。"));
        corpus.push(value.replace('@', "＠"));
    }

    for input in &corpus {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            exercise(input, &locale);
        }));
        assert!(result.is_ok(), "panic on URL corpus input: {input:?}");
    }
}
