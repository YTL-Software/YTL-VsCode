//! Stress / fuzz tests for the SSRF surface.
//!
//! Covers obfuscated IPv4, IPv6 tunnels, wildcard/OAST DNS, URL parsing,
//! legitimate hosts and a deterministic 12k+ iteration no-panic fuzz run.

use ytl_core::locales::{Locale, load_locale};
use ytl_core::security::{
    check_cidr_security, check_mac_info, check_mac_security, check_port_security,
    check_regex_security, check_ssrf_risk, check_url_info, check_url_security, check_uuid_info,
    check_uuid_security,
};
use ytl_core::security_helpers::{
    decode_uuid_v1_v6_timestamp, decode_uuid_v7_timestamp, extract_embedded_ssrf_ip,
    format_mac_colon, identify_internal_hostname, ipv4_host_mask, ipv6_host_mask,
    lookup_mac_vendor, parse_obfuscated_ipv4,
};

fn loc() -> Locale {
    load_locale("en")
}

fn assert_ssrf_blocked(locale: &Locale, input: &str) {
    assert!(
        check_ssrf_risk(input, locale).is_some(),
        "check_ssrf_risk must block {input:?}"
    );
}

fn assert_ssrf_allowed(locale: &Locale, input: &str) {
    assert!(
        check_ssrf_risk(input, locale).is_none(),
        "check_ssrf_risk must allow {input:?}"
    );
}

fn assert_url_blocked(locale: &Locale, input: &str) {
    assert!(
        check_url_security(input, locale).is_some(),
        "check_url_security must block {input:?}"
    );
}

fn assert_url_allowed(locale: &Locale, input: &str) {
    assert!(
        check_url_security(input, locale).is_none(),
        "check_url_security must allow {input:?}"
    );
}

#[test]
fn obfuscated_ipv4_is_blocked() {
    let locale = loc();

    // Decimal
    for host in ["2130706433", "2852039166"] {
        assert!(parse_obfuscated_ipv4(host).is_some(), "parse {host}");
        assert_ssrf_blocked(&locale, host);
    }

    // Hex (single and per-octet)
    for host in ["0x7f000001", "0x7f.0x0.0x0.0x1", "0xa9fea9fe"] {
        assert!(parse_obfuscated_ipv4(host).is_some(), "parse {host}");
        assert_ssrf_blocked(&locale, host);
    }

    // Octal
    for host in ["0177.0.0.1", "0177.0000.0000.0001", "0251.0376.0251.0376"] {
        assert!(parse_obfuscated_ipv4(host).is_some(), "parse {host}");
        assert_ssrf_blocked(&locale, host);
    }

    // Short / POSIX inet_aton forms
    for host in ["127.1", "127.0.1", "10.1", "192.168.1", "0"] {
        assert!(parse_obfuscated_ipv4(host).is_some(), "parse {host}");
        assert_ssrf_blocked(&locale, host);
    }

    // Mixed hex + octal + decimal
    for host in ["0x7f.0177.0.1", "0177.0x0.0.01"] {
        assert!(parse_obfuscated_ipv4(host).is_some(), "parse {host}");
        assert_ssrf_blocked(&locale, host);
    }
}

#[test]
fn ipv6_and_tunnels_are_blocked() {
    let locale = loc();

    // IPv4-mapped (dotted and hex)
    for host in [
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::ffff:7f00:1",
        "::ffff:a9fe:a9fe",
    ] {
        assert_ssrf_blocked(&locale, host);
    }

    // IPv4-compatible
    for host in ["::127.0.0.1", "::169.254.169.254"] {
        assert_ssrf_blocked(&locale, host);
    }

    // 6to4
    for host in ["2002:7f00:0001::1", "2002:a9fe:a9fe::1"] {
        assert_ssrf_blocked(&locale, host);
    }

    // Teredo: inverted client IPv4 -> 169.254.169.254
    assert_ssrf_blocked(&locale, "2001:0000:4136:e378:8000:63bf:5601:5601");

    // NAT64
    for host in ["64:ff9b::169.254.169.254", "64:ff9b::7f00:1"] {
        assert_ssrf_blocked(&locale, host);
    }

    // ULA is local; AWS IPv6 IMDS must still be blocked.
    for host in ["fc00::1", "fd00::1"] {
        assert_ssrf_allowed(&locale, host);
    }
    assert_ssrf_blocked(&locale, "fd00:ec2::254");

    // Link-local with zone IDs / brackets
    for host in ["[fe80::1%eth0]", "[fe80::1%25eth0]"] {
        assert_ssrf_blocked(&locale, host);
    }

    // Multicast
    assert_ssrf_blocked(&locale, "ff02::1");
}

#[test]
fn dns_oast_and_url_vectors_are_blocked() {
    let locale = loc();

    // Wildcard DNS + trailing FQDN dot
    for host in [
        "127.0.0.1.nip.io.",
        "169.254.169.254.sslip.io.",
        "metadata.google.internal.",
    ] {
        if host.contains("metadata.google") {
            assert_url_blocked(&locale, &format!("https://{host}/latest/meta-data"));
        } else {
            assert_ssrf_blocked(&locale, host);
            assert_url_blocked(&locale, &format!("https://{host}/"));
        }
    }

    // OAST / callback domains
    for host in [
        "foo.oastify.com",
        "x.burpcollaborator.net",
        "abc123.interact.sh",
    ] {
        assert_url_blocked(&locale, &format!("https://{host}/ping"));
    }

    // Domain-boundary matching: no false positives
    for host in ["notburpcollaborator.net", "notoastify.com"] {
        assert_url_allowed(&locale, &format!("https://{host}/"));
    }

    // Mixed-case scheme and IPv6 brackets
    assert_url_blocked(&locale, "HTTP://169.254.169.254");
    assert_url_blocked(&locale, "hTtP://[::ffff:127.0.0.1]:8080");
}

#[test]
fn legitimate_addresses_are_allowed() {
    let locale = loc();

    for host in [
        "8.8.8.8",
        "1.1.1.1",
        "93.184.216.34",
        "2606:4700:4700::1111",
        "127.0.0.1",
        "127.0.0.53",
        "::1",
        "fc00::1",
        "fd00::1",
    ] {
        assert_ssrf_allowed(&locale, host);
    }

    for boundary in ["127.0.0.0", "127.255.255.255"] {
        assert_ssrf_blocked(&locale, boundary);
    }

    let dns_url = format!("https://{}.{}.{}.{}/", 8, 8, 8, 8);
    assert_url_allowed(&locale, "https://example.com");
    assert_url_allowed(&locale, &dns_url);
}

#[test]
fn host_masks_are_total_for_every_prefix() {
    assert_eq!(ipv4_host_mask(0), u32::MAX);
    assert_eq!(ipv4_host_mask(32), 0);
    assert_eq!(ipv6_host_mask(0), u128::MAX);
    assert_eq!(ipv6_host_mask(128), 0);

    for prefix in 0u16..=255 {
        let _ = ipv4_host_mask(prefix as u8);
        let _ = ipv6_host_mask(prefix as u8);
    }
}

#[test]
fn known_panic_edges_do_not_panic() {
    let locale = loc();

    // Non-ASCII strings whose byte length matches MAC/UUID slices.
    for s in ["€€€€", "éééééé", "𝕏𝕏𝕏", "ππππππ"] {
        let _ = check_mac_security(s, &locale);
        let _ = check_mac_info(s, &locale);
        let _ = check_uuid_security(s, &locale);
        let _ = check_uuid_info(s, &locale);
        let _ = format_mac_colon(s);
        let _ = decode_uuid_v1_v6_timestamp(s, '1');
        let _ = decode_uuid_v1_v6_timestamp(s, '6');
        let _ = decode_uuid_v7_timestamp(s);
    }

    // Out-of-range CIDR prefixes used to shift by 32/128.
    for s in [
        "1.2.3.4/33",
        "8.8.8.8/999",
        "::1/129",
        "2001:db8::/999",
        "0.0.0.0/4294967296",
    ] {
        let _ = check_cidr_security(s, &locale);
    }
}

// Deterministic xorshift64 — no external RNG dependency.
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
        (self.next() % n as u64) as usize
    }
}

fn exercise_all(s: &str, locale: &Locale) {
    // security.rs
    let _ = check_ssrf_risk(s, locale);
    let _ = check_url_security(s, locale);
    let _ = check_url_info(s, locale);
    let _ = check_cidr_security(s, locale);
    let _ = check_mac_security(s, locale);
    let _ = check_mac_info(s, locale);
    let _ = check_uuid_security(s, locale);
    let _ = check_uuid_info(s, locale);
    let _ = check_port_security(s, locale);
    let _ = check_regex_security(s, locale);

    // security_helpers.rs
    let _ = parse_obfuscated_ipv4(s);
    let _ = extract_embedded_ssrf_ip(s);
    let _ = identify_internal_hostname(s);
    let _ = lookup_mac_vendor(s);
    let _ = format_mac_colon(s);
    let _ = decode_uuid_v1_v6_timestamp(s, '1');
    let _ = decode_uuid_v1_v6_timestamp(s, '6');
    let _ = decode_uuid_v7_timestamp(s);
}

#[test]
fn fuzz_security_surface_never_panics() {
    let locale = loc();
    let alphabet: Vec<char> = "0123456789abcdefABCDEF.:[]%_-/\\@?# \t"
        .chars()
        .chain(['é', '€', '𝕏', '\u{200b}', '\n'])
        .collect();

    let seeds = [
        "127.0.0.1",
        "169.254.169.254",
        "2130706433",
        "0x7f.0x0.0x0.0x1",
        "::ffff:169.254.169.254",
        "2001:0000:4136:e378:8000:63bf:5601:5601",
        "64:ff9b::7f00:1",
        "[fe80::1%25eth0]",
        "127.0.0.1.nip.io.",
        "https://foo.oastify.com/",
        "hTtP://[::ffff:127.0.0.1]:8080",
        "€€€€",
        "1.2.3.4/33",
        "::1/129",
        "",
        "[",
        "[[::1]]",
        "%25%eth0",
    ];

    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);

    for i in 0..12_000usize {
        let mut s = if i % 7 == 0 {
            // Mutate a known seed.
            let mut base: Vec<char> = seeds[rng.below(seeds.len())].chars().collect();
            match rng.below(4) {
                0 if !base.is_empty() => {
                    base.remove(rng.below(base.len()));
                }
                1 => base.insert(
                    rng.below(base.len() + 1),
                    alphabet[rng.below(alphabet.len())],
                ),
                2 => base.push(alphabet[rng.below(alphabet.len())]),
                _ if !base.is_empty() => {
                    base.truncate(rng.below(base.len()) + 1);
                }
                _ => {}
            }
            base.into_iter().collect::<String>()
        } else {
            // Fully random, occasionally very long.
            let len = if i % 1_000 == 0 { 4_096 } else { rng.below(64) };
            let mut buf = String::with_capacity(len);
            for _ in 0..len {
                buf.push(alphabet[rng.below(alphabet.len())]);
            }
            buf
        };

        // Sprinkle a few synthetic URL wrappers so parse_url_parts is exercised too.
        if i % 11 == 0 {
            s = format!("http://[{}]:{}", s, i % 70_000);
        } else if i % 13 == 0 {
            s = format!("https://{}", s);
        } else if i % 17 == 0 {
            s = format!("{}/{}", s, s);
        }

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            exercise_all(&s, &locale);
        }));
        assert!(result.is_ok(), "panic on fuzz input: {s:?}");
    }
}
