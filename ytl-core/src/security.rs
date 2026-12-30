use crate::locales::Locale;
use crate::security_helpers::{
    CLOUD_METADATA_V4, CLOUD_METADATA_V6, OAST_SUFFIXES, decode_uuid_v1_v6_timestamp,
    decode_uuid_v7_timestamp, extract_embedded_ssrf_ip, format_with_spaces,
    identify_internal_hostname, imds_standard_for_v4, ipv4_host_mask, ipv6_host_mask,
    lookup_mac_vendor, parse_obfuscated_ipv4,
};
use crate::validators::ValidationError;
use crate::validators::parse_url_parts;
use regex::Regex;
use std::sync::OnceLock;

/// Нормализует хост перед SSRF-проверками:
/// - убирает квадратные скобки IPv6 (`[::1]`, `[::1]:443`);
/// - отбрасывает zone-id (`fe80::1%eth0`, `fe80::1%25eth0`);
/// - убирает завершающую точку FQDN (`example.com.`).
fn sanitize_host(raw: &str) -> &str {
    let trimmed = raw.trim();
    let host = match trimmed.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(inner, _)| inner),
        None => trimmed,
    };
    let host = host.split_once('%').map_or(host, |(base, _)| base);
    host.strip_suffix('.').unwrap_or(host)
}

/// Декодирует `%XX` в хосте; возвращает `None`, если `%XX` не было.
fn decode_percent_host(host: &str) -> Option<String> {
    if !host.contains('%') {
        return None;
    }
    let bytes = host.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                changed = true;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    changed.then(|| String::from_utf8_lossy(&out).into_owned())
}

/// Собирает IPv4-адрес из двух 16-битных сегментов IPv6.
#[inline]
fn ipv4_from_pair(hi: u16, lo: u16) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new(
        (hi >> 8) as u8,
        (hi & 0xff) as u8,
        (lo >> 8) as u8,
        (lo & 0xff) as u8,
    )
}

/// `true`, если `host` равен `suffix` или является его поддоменом.
fn matches_domain_suffix(host: &str, suffix: &str) -> bool {
    host == suffix
        || host
            .strip_suffix(suffix)
            .map_or(false, |prefix| prefix.ends_with('.'))
}

/// `true` для адресов, которые не являются публичными (RFC1918, loopback,
/// link-local, CGNAT, reserved, ULA, multicast и т.п.).
fn is_private_or_special_ip(ip: &str) -> bool {
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        let o = v4.octets();
        return o[0] == 0
            || o[0] == 10
            || o[0] == 127
            || (o[0] == 100 && (64..=127).contains(&o[1]))
            || (o[0] == 169 && o[1] == 254)
            || (o[0] == 172 && (16..=31).contains(&o[1]))
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 192 && o[1] == 0 && o[2] == 0 && !matches!(o[3], 9 | 10))
            || (o[0] == 192 && o[1] == 88 && o[2] == 99)
            || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
            || (o[0] == 198 && o[1] == 51 && o[2] == 100)
            || (o[0] == 203 && o[1] == 0 && o[2] == 113)
            || o[0] >= 224;
    }
    if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
        let segs = v6.segments();
        return v6.is_unspecified()
            || v6.is_loopback()
            || v6.is_unicast_link_local()
            || v6.is_multicast()
            || (segs[0] & 0xfe00) == 0xfc00;
    }
    false
}

pub fn check_ssrf_risk(ip: &str, locale: &Locale) -> Option<ValidationError> {
    let ip = sanitize_host(ip);
    let ip_lower = ip.to_ascii_lowercase();
    // ==========================================
    // 0. ПРОВЕРКА ОБФУСКАЦИИ И WILDCARD DNS (ДО СТАНДАРТНОГО ПАРСИНГА!)
    // ==========================================

    // 0.1. Пробуем распарсить обфусцированный IPv4 (decimal, hex, octal, short-form)
    if let Some(obf_ip) = parse_obfuscated_ipv4(ip) {
        return Some(
            ValidationError::new(
                &locale.security_ssrf_obfuscated_ip.replacen("{}", ip, 1),
                &locale
                    .security_ssrf_obfuscated_ip_msg
                    .replacen("{}", ip, 1)
                    .replacen("{}", &obf_ip.to_string(), 1),
            )
            .with_rule("security.ipv4.obfuscated_ip"),
        );
    }

    // 0.2. Проверяем wildcard DNS (nip.io, sslip.io и т.д.)
    if let Some((extracted_ip, _provider)) = extract_embedded_ssrf_ip(&ip_lower) {
        let is_flagged = is_private_or_special_ip(&extracted_ip)
            || check_ssrf_risk(&extracted_ip, locale).map_or(false, |w| !w.is_info);
        if is_flagged {
            let rule = if extracted_ip.parse::<std::net::Ipv6Addr>().is_ok() {
                "security.ipv6.wildcard_dns"
            } else {
                "security.ipv4.wildcard_dns"
            };
            return Some(
                ValidationError::new(
                    &locale.security_ssrf_wildcard_dns.replacen("{}", ip, 1),
                    &locale
                        .security_ssrf_wildcard_dns_msg
                        .replacen("{}", ip, 1)
                        .replacen("{}", &extracted_ip, 1),
                )
                .with_rule(rule),
            );
        }
    }

    // ==========================================
    // 1. IPv4 (Спец. адреса и SSRF)
    // ==========================================
    if let Ok(ipv4) = ip.parse::<std::net::Ipv4Addr>() {
        let ip_str = ipv4.to_string();
        let octets = ipv4.octets();

        // 1.1. Облачные метаданные (IMDS) и шлюзы оркестраторов (ПЕРВЫМ, до проверки подсетей!)
        if let Some((_, target)) = CLOUD_METADATA_V4.iter().find(|(addr, _)| *addr == octets) {
            let detail = format!("{} ({})", ip_str, target);
            return Some(
                ValidationError::new(
                    &locale.security_cloud_metadata,
                    &locale
                        .security_cloud_metadata_msg
                        .replacen("{}", &detail, 1)
                        .replacen("{}", imds_standard_for_v4(octets), 1),
                )
                .with_rule("security.ipv4.metadata"),
            );
        }

        // 1.2. IETF Protocol Assignments (192.0.0.0/24, RFC 6890)
        if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
            if matches!(octets[3], 9 | 10) {
                return None;
            }

            let sub = match octets[3] {
                0..=7 => Some("IPv4 Service Continuity Prefix, RFC 7335"),
                8 => Some("IPv4 dummy address, RFC 7600"),
                170 | 171 => Some("NAT64/DNS64 Discovery, RFC 8880"),
                _ => None,
            };
            let detail = match sub {
                Some(desc) => format!("{} — 192.0.0.0/24 ({})", ip_str, desc),
                None => format!("{} — 192.0.0.0/24", ip_str),
            };
            return Some(
                ValidationError::new(
                    &locale
                        .security_reserved_block
                        .replacen("{}", "192.0.0.0/24", 1),
                    &locale
                        .security_reserved_block_msg
                        .replacen("{}", &detail, 1),
                )
                .with_rule("security.ipv4.reserved_block"),
            );
        }

        // 1.3. Unspecified (0.0.0.0) и "This network" (0.0.0.0/8)
        if ip_str == "0.0.0.0" {
            return Some(
                ValidationError::new(
                    &locale.security_unspecified.replacen("{}", &ip_str, 1),
                    &locale.security_unspecified_msg.replacen("{}", &ip_str, 1),
                )
                .with_rule("security.ipv4.unspecified"),
            );
        }
        if octets[0] == 0 {
            let detail = format!("{} — 0.0.0.0/8", ip_str);
            return Some(
                ValidationError::new(
                    &locale
                        .security_reserved_block
                        .replacen("{}", "0.0.0.0/8", 1),
                    &locale
                        .security_reserved_block_msg
                        .replacen("{}", &detail, 1),
                )
                .with_rule("security.ipv4.reserved_block"),
            );
        }

        // 1.4. Loopback (127.0.0.0/8): стандартные системные адреса тихие, остальные подсвечиваем
        if octets[0] == 127 {
            let is_common_loopback =
                (octets[1] == 0 && octets[2] == 0 && matches!(octets[3], 1 | 11 | 53 | 54))
                    || (octets[1] == 0 && octets[2] == 1 && octets[3] == 1);
            if is_common_loopback {
                return None;
            }
            let is_boundary = (octets[1] == 0 && octets[2] == 0 && octets[3] == 0)
                || (octets[1] == 255 && octets[2] == 255 && octets[3] == 255);
            let (title, msg) = if is_boundary {
                (
                    &locale.security_loopback_edge,
                    &locale.security_loopback_edge_msg,
                )
            } else {
                (
                    &locale.security_loopback_alt,
                    &locale.security_loopback_alt_msg,
                )
            };
            let rule = if is_boundary {
                "security.ipv4.loopback_edge"
            } else {
                "security.ipv4.loopback_alt"
            };
            return Some(
                ValidationError::new(
                    &title.replacen("{}", &ip_str, 1),
                    &msg.replacen("{}", &ip_str, 1),
                )
                .with_rule(rule),
            );
        }

        // 1.5. Benchmarking (198.18.0.0/15, RFC 2544)
        if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
            return Some(
                ValidationError::new(
                    &locale.security_benchmark.replacen("{}", "198.18.0.0/15", 1),
                    &locale.security_benchmark_msg.replacen("{}", &ip_str, 1),
                )
                .with_rule("security.ipv4.benchmark"),
            );
        }

        // 1.6. 6to4 Anycast Relay (192.88.99.0/24, RFC 3068 / RFC 7526)
        if octets[0] == 192 && octets[1] == 88 && octets[2] == 99 {
            return Some(
                ValidationError::new(
                    &locale
                        .security_6to4_relay
                        .replacen("{}", "192.88.99.0/24", 1),
                    &locale.security_6to4_relay_msg.replacen("{}", &ip_str, 1),
                )
                .with_rule("security.ipv4.6to4_relay"),
            );
        }

        // 1.7. Безопасная локалка RFC 1918
        if octets[0] == 10 {
            return None;
        }
        if octets[0] == 172 && (octets[1] >= 16 && octets[1] <= 31) {
            return None;
        }
        if octets[0] == 192 && octets[1] == 168 {
            return None;
        }

        // 1.8. Link-Local / APIPA (169.254.0.0/16)
        if octets[0] == 169 && octets[1] == 254 {
            let detail = match (octets[2], octets[3]) {
                (169, 123) => format!("{} (AWS Time Sync Service, NTP)", ip_str),
                (169, 249..=252) => format!("{} (AWS VPC reserved, adjacent to IMDS)", ip_str),
                (169, 253) => format!("{} (AWS Amazon DNS Server / Route 53 Resolver)", ip_str),
                _ => ip_str.clone(),
            };
            return Some(
                ValidationError::new(
                    &locale
                        .security_link_local
                        .replacen("{}", "169.254.0.0/16", 1),
                    &locale.security_link_local_msg.replacen("{}", &detail, 1),
                )
                .with_rule("security.ipv4.link_local"),
            );
        }

        // 1.9. CGNAT / Shared Address Space (100.64.0.0/10, RFC 6598)
        if octets[0] == 100 && (octets[1] >= 64 && octets[1] <= 127) {
            return Some(
                ValidationError::new(
                    &locale.security_cgnat.replacen("{}", "100.64.0.0/10", 1),
                    &locale.security_cgnat_msg.replacen("{}", &ip_str, 1),
                )
                .with_rule("security.ipv4.cgnat"),
            );
        }

        // 1.10. Limited Broadcast (255.255.255.255)
        if ip_str == "255.255.255.255" {
            return Some(
                ValidationError::new(&locale.security_broadcast, &locale.security_broadcast_msg)
                    .with_rule("security.ipv4.broadcast"),
            );
        }

        // 1.11. Multicast (224.0.0.0/4)
        if octets[0] >= 224 && octets[0] <= 239 {
            return Some(
                ValidationError::new(
                    &locale.security_multicast.replacen("{}", "224.0.0.0/4", 1),
                    &locale.security_multicast_msg.replacen("{}", &ip_str, 1),
                )
                .with_rule("security.ipv4.multicast"),
            );
        }

        // 1.12. Class E / Reserved for Future Use (240.0.0.0/4)
        if octets[0] >= 240 {
            let msg = locale
                .security_class_e_msg
                .replacen("{}", &ip_str, 1)
                .replacen("{}", &octets[0].to_string(), 1);
            return Some(
                ValidationError::new(&locale.security_class_e, &msg)
                    .with_rule("security.ipv4.class_e"),
            );
        }

        // 1.13. Тестовые сети документации TEST-NET (RFC 5737)
        let test_net = if octets[0] == 192 && octets[1] == 0 && octets[2] == 2 {
            Some("TEST-NET-1 (192.0.2.0/24)")
        } else if octets[0] == 198 && octets[1] == 51 && octets[2] == 100 {
            Some("TEST-NET-2 (198.51.100.0/24)")
        } else if octets[0] == 203 && octets[1] == 0 && octets[2] == 113 {
            Some("TEST-NET-3 (203.0.113.0/24)")
        } else {
            None
        };

        if let Some(net_name) = test_net {
            let detail = format!("{} — {}", ip_str, net_name);
            return Some(
                ValidationError::info(
                    &locale.security_test_net,
                    &locale.security_test_net_msg.replacen("{}", &detail, 1),
                )
                .with_rule("security.ipv4.test_net"),
            );
        }
    }

    // ==========================================
    // 2. IPv6 (SSRF-ловушки и спец. адреса)
    // ==========================================
    if let Ok(ipv6) = ip.parse::<std::net::Ipv6Addr>() {
        let segs = ipv6.segments();

        // 2.1. IPv4-mapped IPv6 (::ffff:0:0/96) — вытаскиваем встроенный IPv4 и проверяем на IMDS
        if let Some(mapped_v4) = ipv6.to_ipv4_mapped() {
            let octets = mapped_v4.octets();
            if let Some((_, target)) = CLOUD_METADATA_V4.iter().find(|(addr, _)| *addr == octets) {
                let detail = format!("{} -> {} ({})", ip, mapped_v4, target);
                return Some(
                    ValidationError::new(
                        &locale.security_cloud_metadata,
                        &locale
                            .security_cloud_metadata_msg
                            .replacen("{}", &detail, 1)
                            .replacen("{}", imds_standard_for_v4(octets), 1),
                    )
                    .with_rule("security.ipv6.metadata"),
                );
            }
            let msg = locale
                .security_ipv4_mapped_msg
                .replacen("{}", ip, 1)
                .replacen("{}", &mapped_v4.to_string(), 1);
            return Some(
                ValidationError::new(&locale.security_ipv4_mapped, &msg)
                    .with_rule("security.ipv6.ipv4_mapped"),
            );
        }
        // 2.1a. IPv4-translated IPv6 (::ffff:0:0:0/96 — RFC 2765)
        if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
            let translated_v4 = ipv4_from_pair(segs[6], segs[7]);
            let octets = translated_v4.octets();
            if let Some((_, target)) = CLOUD_METADATA_V4.iter().find(|(addr, _)| *addr == octets) {
                let detail = format!("{} -> IPv4-translated {} ({})", ip, translated_v4, target);
                return Some(
                    ValidationError::new(
                        &locale.security_cloud_metadata,
                        &locale
                            .security_cloud_metadata_msg
                            .replacen("{}", &detail, 1)
                            .replacen("{}", imds_standard_for_v4(octets), 1),
                    )
                    .with_rule("security.ipv6.metadata"),
                );
            }
            let msg = locale
                .security_ipv4_translated_msg
                .replacen("{}", ip, 1)
                .replacen("{}", &translated_v4.to_string(), 1);
            return Some(
                ValidationError::new(&locale.security_ipv4_translated, &msg)
                    .with_rule("security.ipv6.ipv4_translated"),
            );
        }
        // 2.2. Unspecified адрес (:: и 0:0:0:0:0:0:0:0)
        if ipv6.is_unspecified() {
            return Some(
                ValidationError::new(
                    &locale.security_unspecified.replacen("{}", ip, 1),
                    &locale.security_unspecified_msg.replacen("{}", ip, 1),
                )
                .with_rule("security.ipv6.unspecified"),
            );
        }

        // 2.3. AWS IPv6 Metadata (fd00:ec2::254) — ДО общей проверки ULA!
        if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
            let detail = format!("{} (AWS EC2 IPv6 IMDS)", ip);
            return Some(
                ValidationError::new(
                    &locale.security_cloud_metadata,
                    &locale
                        .security_cloud_metadata_msg
                        .replacen("{}", &detail, 1)
                        .replacen("{}", "RFC 4193 (Unique Local Address fc00::/7)", 1),
                )
                .with_rule("security.ipv6.metadata"),
            );
        }

        // 2.3a. Loopback (::1/128) и ULA (fc00::/7) — локальные адреса, не SSRF.
        // AWS IPv6 IMDS (fd00:ec2::254) уже проверен выше.

        // 2.4. Тестовая сеть документации RFC 3849 (2001:db8::/32)
        if segs[0] == 0x2001 && segs[1] == 0x0db8 {
            let detail = format!("{} — IPv6 Documentation (2001:db8::/32)", ip);
            return Some(
                ValidationError::info(
                    &locale.security_test_net,
                    &locale.security_test_net_msg.replacen("{}", &detail, 1),
                )
                .with_rule("security.ipv6.test_net"),
            );
        }

        // 2.5. IPv6 Link-Local (fe80::/10)
        if ipv6.is_unicast_link_local() {
            return Some(
                ValidationError::new(
                    &locale.security_link_local.replacen("{}", "fe80::/10", 1),
                    &locale.security_link_local_msg.replacen("{}", ip, 1),
                )
                .with_rule("security.ipv6.link_local"),
            );
        }

        // 2.6. IPv6 Multicast (ff00::/8)
        if ipv6.is_multicast() {
            return Some(
                ValidationError::new(
                    &locale.security_multicast.replacen("{}", "ff00::/8", 1),
                    &locale.security_multicast_msg.replacen("{}", ip, 1),
                )
                .with_rule("security.ipv6.multicast"),
            );
        }

        // 2.7. Устаревший IPv4-compatible IPv6 (::w.x.y.z — RFC 4291 §2.5.5.1, кроме :: и ::1)
        if !ipv6.is_unspecified() && !ipv6.is_loopback() && segs[0..6] == [0, 0, 0, 0, 0, 0] {
            let embedded_v4 = ipv4_from_pair(segs[6], segs[7]);
            let octets = embedded_v4.octets();
            if let Some((_, target)) = CLOUD_METADATA_V4.iter().find(|(addr, _)| *addr == octets) {
                let detail = format!("{} -> IPv4-compatible {} ({})", ip, embedded_v4, target);
                return Some(
                    ValidationError::new(
                        &locale.security_cloud_metadata,
                        &locale
                            .security_cloud_metadata_msg
                            .replacen("{}", &detail, 1)
                            .replacen("{}", imds_standard_for_v4(octets), 1),
                    )
                    .with_rule("security.ipv6.metadata"),
                );
            }
            let msg = locale
                .security_ipv4_compatible_msg
                .replacen("{}", ip, 1)
                .replacen("{}", &embedded_v4.to_string(), 1);
            return Some(
                ValidationError::new(&locale.security_ipv4_compatible, &msg)
                    .with_rule("security.ipv6.ipv4_compatible"),
            );
        }
        // 2.8. NAT64 Well-Known (64:ff9b::/96 — RFC 6052) и Local-Use (64:ff9b:1::/48 — RFC 8215)
        let is_nat64_wkp = matches!(
            (segs[0], segs[1], segs[2], segs[3], segs[4], segs[5]),
            (0x0064, 0xff9b, 0, 0, 0, 0)
        );
        let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
        if is_nat64_wkp || is_nat64_local {
            let nat64_v4 = ipv4_from_pair(segs[6], segs[7]);
            let v4_octets = nat64_v4.octets();
            if let Some((_, target)) = CLOUD_METADATA_V4
                .iter()
                .find(|(addr, _)| *addr == v4_octets)
            {
                let detail = format!("{} -> NAT64 {} ({})", ip, nat64_v4, target);
                return Some(
                    ValidationError::new(
                        &locale.security_cloud_metadata,
                        &locale
                            .security_cloud_metadata_msg
                            .replacen("{}", &detail, 1)
                            .replacen("{}", imds_standard_for_v4(v4_octets), 1),
                    )
                    .with_rule("security.ipv6.metadata"),
                );
            }
            let block = if is_nat64_wkp {
                "64:ff9b::/96 — NAT64"
            } else {
                "64:ff9b:1::/48 — Local-Use NAT64"
            };
            let detail = format!("{} (NAT64 -> {})", ip, nat64_v4);
            return Some(
                ValidationError::new(
                    &locale.security_reserved_block.replacen("{}", block, 1),
                    &locale
                        .security_reserved_block_msg
                        .replacen("{}", &detail, 1),
                )
                .with_rule("security.ipv6.reserved_block"),
            );
        }
        // 2.9. Устаревшие туннели 6to4 (2002::/16) и Teredo (2001:0000::/32)
        if segs[0] == 0x2002 {
            let embedded_v4 = ipv4_from_pair(segs[1], segs[2]);
            let v4_octets = embedded_v4.octets();
            if let Some((_, target)) = CLOUD_METADATA_V4
                .iter()
                .find(|(addr, _)| *addr == v4_octets)
            {
                let detail = format!("{} -> 6to4 {} ({})", ip, embedded_v4, target);
                return Some(
                    ValidationError::new(
                        &locale.security_cloud_metadata,
                        &locale
                            .security_cloud_metadata_msg
                            .replacen("{}", &detail, 1)
                            .replacen("{}", imds_standard_for_v4(v4_octets), 1),
                    )
                    .with_rule("security.ipv6.metadata"),
                );
            }
            let detail = format!("{} (6to4 -> {})", ip, embedded_v4);
            return Some(
                ValidationError::new(
                    &locale.security_6to4_relay.replacen("{}", "2002::/16", 1),
                    &locale.security_6to4_relay_msg.replacen("{}", &detail, 1),
                )
                .with_rule("security.ipv6.6to4_relay"),
            );
        }
        if segs[0] == 0x2001 && segs[1] == 0x0000 {
            // Teredo: последние 32 бита — инвертированный IPv4-адрес клиента.
            let teredo_v4 = ipv4_from_pair(!segs[6], !segs[7]);
            let v4_octets = teredo_v4.octets();
            if let Some((_, target)) = CLOUD_METADATA_V4
                .iter()
                .find(|(addr, _)| *addr == v4_octets)
            {
                let detail = format!("{} -> Teredo {} ({})", ip, teredo_v4, target);
                return Some(
                    ValidationError::new(
                        &locale.security_cloud_metadata,
                        &locale
                            .security_cloud_metadata_msg
                            .replacen("{}", &detail, 1)
                            .replacen("{}", imds_standard_for_v4(v4_octets), 1),
                    )
                    .with_rule("security.ipv6.metadata"),
                );
            }
            let detail = format!("{} (Teredo 2001::/32 -> {})", ip, teredo_v4);
            return Some(
                ValidationError::new(
                    &locale
                        .security_reserved_block
                        .replacen("{}", "2001::/32 — Teredo", 1),
                    &locale
                        .security_reserved_block_msg
                        .replacen("{}", &detail, 1),
                )
                .with_rule("security.ipv6.reserved_block"),
            );
        }

        // 2.10. Устаревший Site-Local (fec0::/10 — RFC 3879) и Discard-Only (100::/64 — RFC 6666)
        if (segs[0] & 0xffc0) == 0xfec0 {
            let detail = format!("{} (Deprecated Site-Local fec0::/10)", ip);
            return Some(
                ValidationError::new(
                    &locale
                        .security_reserved_block
                        .replacen("{}", "fec0::/10", 1),
                    &locale
                        .security_reserved_block_msg
                        .replacen("{}", &detail, 1),
                )
                .with_rule("security.ipv6.reserved_block"),
            );
        }
        if segs[0..4] == [0x0100, 0, 0, 0] {
            let detail = format!("{} (Discard-Only 100::/64)", ip);
            return Some(
                ValidationError::new(
                    &locale.security_reserved_block.replacen("{}", "100::/64", 1),
                    &locale
                        .security_reserved_block_msg
                        .replacen("{}", &detail, 1),
                )
                .with_rule("security.ipv6.reserved_block"),
            );
        }

        // 2.11. IPv6 Benchmarking (2001:2::/48 — RFC 5180)
        if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000 {
            return Some(
                ValidationError::new(
                    &locale.security_benchmark.replacen("{}", "2001:2::/48", 1),
                    &locale.security_benchmark_msg.replacen("{}", ip, 1),
                )
                .with_rule("security.ipv6.benchmark"),
            );
        }

        // 2.12. IPv6 Modified EUI-64 (утечка физического MAC-адреса в Interface ID — RFC 4291 / RFC 8981)
        if (segs[5] & 0x00ff) == 0x00ff && (segs[6] & 0xff00) == 0xfe00 {
            let b0 = ((segs[4] >> 8) as u8) ^ 0x02;
            let b1 = (segs[4] & 0xff) as u8;
            let b2 = (segs[5] >> 8) as u8;
            let b3 = (segs[6] & 0xff) as u8;
            let b4 = (segs[7] >> 8) as u8;
            let b5 = (segs[7] & 0xff) as u8;

            let mac_clean = format!(
                "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                b0, b1, b2, b3, b4, b5
            );
            let mac_formatted = format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                b0, b1, b2, b3, b4, b5
            );

            let mac_display = if let Some((vendor, _)) = lookup_mac_vendor(&mac_clean) {
                format!("{} — {}", mac_formatted, vendor)
            } else if (b0 & 0b0000_0010) != 0 {
                format!("{} — {}", mac_formatted, locale.security_uuid_laa_virtual)
            } else {
                mac_formatted
            };

            let msg = locale
                .security_ipv6_eui64_msg
                .replacen("{}", ip, 1)
                .replacen("{}", &mac_display, 1);

            return Some(
                ValidationError::new(&locale.security_ipv6_eui64, &msg)
                    .with_rule("security.ipv6.eui64"),
            );
        }
    }

    None
}

// ==========================================
// 3. MAC-адреса (Служебные)
// ==========================================
pub fn check_mac_security(mac: &str, locale: &Locale) -> Option<ValidationError> {
    let clean = mac
        .replace(|c| c == ':' || c == '-' || c == '.', "")
        .to_lowercase();

    // Только ASCII-hex: байтовые срезы ниже не должны попадать на не-char-boundary.
    if clean.len() != 12 || !clean.is_ascii() {
        return None;
    }

    // 1. Нулевой адрес
    if clean == "000000000000" {
        return Some(
            ValidationError::new(&locale.security_mac_zero, &locale.security_mac_zero_msg)
                .with_rule("security.mac.zero"),
        );
    }

    // 2. Широковещательный (Broadcast)
    if clean == "ffffffffffff" {
        return Some(
            ValidationError::new(
                &locale.security_mac_broadcast,
                &locale.security_mac_broadcast_msg,
            )
            .with_rule("security.mac.broadcast"),
        );
    }

    // 3. Служебные L2-протоколы (01:80:C2:00:00:00..0F)
    if clean.starts_with("0180c200000") {
        let formatted_mac = format!(
            "{}:{}:{}:{}:{}:{}",
            &clean[0..2],
            &clean[2..4],
            &clean[4..6],
            &clean[6..8],
            &clean[8..10],
            &clean[10..12]
        )
        .to_uppercase();

        let proto = match &clean[10..12] {
            "00" => "STP / RSTP (Spanning Tree Protocol)",
            "01" => "Ethernet PAUSE (IEEE 802.3x Flow Control)",
            "02" => "LACP (Link Aggregation Control Protocol)",
            "03" => "IEEE 802.1X (Port-Based Network Access Control)",
            "0e" => "LLDP (Link Layer Discovery Protocol)",
            _ => "IEEE 802.1 Reserved Bridge Group",
        };

        let msg = locale
            .security_mac_l2_proto_msg
            .replacen("{}", &formatted_mac, 1)
            .replacen("{}", proto, 1);

        return Some(
            ValidationError::new(&locale.security_mac_l2_proto, &msg)
                .with_rule("security.mac.l2_proto"),
        );
    }

    // 3.1. Зарезервированный IPv6 multicast MAC (33:33:xx:xx:xx:xx — RFC 2464 §7)
    if clean.starts_with("3333") {
        let formatted_mac = format!(
            "{}:{}:{}:{}:{}:{}",
            &clean[0..2],
            &clean[2..4],
            &clean[4..6],
            &clean[6..8],
            &clean[8..10],
            &clean[10..12]
        )
        .to_uppercase();

        let proto = match &clean[4..12] {
            "00000001" => "IPv6 All-Nodes multicast (ff02::1)".to_string(),
            "00000002" => "IPv6 All-Routers multicast (ff02::2)".to_string(),
            "00000016" => "IPv6 MLDv2 routers multicast (ff02::16)".to_string(),
            "000000fb" => "IPv6 mDNSv6 multicast (ff02::fb)".to_string(),
            tail => format!(
                "IPv6 multicast mapping (ffxx::{}:{})",
                &tail[0..4],
                &tail[4..8]
            ),
        };

        let msg = locale
            .security_mac_ipv6_mcast_msg
            .replacen("{}", &formatted_mac, 1)
            .replacen("{}", &proto, 1);

        return Some(
            ValidationError::new(&locale.security_mac_ipv6_mcast, &msg)
                .with_rule("security.mac.ipv6_mcast"),
        );
    }

    // 4. Виртуальные шлюзы VRRP / HSRP (Риск перехвата шлюза)
    if clean.starts_with("00005e0001")
        || clean.starts_with("00005e0002")
        || clean.starts_with("00000c07ac")
        || clean.starts_with("00000c9ff")
    {
        let formatted_mac = format!(
            "{}:{}:{}:{}:{}:{}",
            &clean[0..2],
            &clean[2..4],
            &clean[4..6],
            &clean[6..8],
            &clean[8..10],
            &clean[10..12]
        )
        .to_uppercase();

        let group_id = u8::from_str_radix(&clean[10..12], 16).unwrap_or(0);

        let (proto_info, standard) = if clean.starts_with("00005e0001") {
            (
                format!("VRRPv2 (VRID {})", group_id),
                "RFC 5798 §7.3 (VRRP)",
            )
        } else if clean.starts_with("00005e0002") {
            (
                format!("VRRPv3 IPv6 (VRID {})", group_id),
                "RFC 9568 §7.3 (VRRPv3)",
            )
        } else if clean.starts_with("00000c9ff") {
            (format!("Cisco HSRPv2 (ID {})", group_id), "Cisco HSRPv2")
        } else {
            (
                format!("Cisco HSRP (ID {})", group_id),
                "RFC 2281 (Cisco HSRP)",
            )
        };

        let msg = locale
            .security_mac_vrrp_hsrp_msg
            .replacen("{}", &formatted_mac, 1)
            .replacen("{}", &proto_info, 1)
            .replacen("{}", standard, 1);

        return Some(
            ValidationError::new(&locale.security_mac_vrrp_hsrp, &msg)
                .with_rule("security.mac.vrrp_hsrp"),
        );
    }

    // 5. Тестовые / мусорные заглушки (ОБНОВЛЁННЫЙ БЛОК)
    let dummy_pattern = if clean.starts_with("00005e0053") {
        Some("00:00:5E:00:53:xx (RFC 7042 §2.1.2 Documentation Unicast)")
    } else if clean.starts_with("01005e9010") {
        Some("01:00:5E:90:10:xx (RFC 7042 §2.1.2 Documentation Multicast)")
    } else if clean.starts_with("deadbeef") {
        Some("DE:AD:BE:EF:xx:xx")
    } else if clean == "1234567890ab" {
        Some("12:34:56:78:90:AB")
    } else if clean == "001122334455" {
        Some("00:11:22:33:44:55")
    } else if clean == "02004c4f4f50" {
        Some("02:00:4C:4F:4F:50 (MS Loopback)")
    } else {
        None
    };

    if let Some(pattern) = dummy_pattern {
        let msg = locale.security_mac_dummy_msg.replacen("{}", pattern, 1);
        return Some(
            ValidationError::new(&locale.security_mac_dummy, &msg).with_rule("security.mac.dummy"),
        );
    }

    // 6. Multicast (I/G бит = 1)
    if let Ok(first_byte) = u8::from_str_radix(&clean[0..2], 16) {
        if first_byte & 0b0000_0001 == 1 {
            let octet_upper = clean[0..2].to_uppercase();
            let octet_hex = format!("0x{}", octet_upper);
            let last_digit = &octet_upper[1..2];
            let fixed_octet = format!("0x{:02X}", first_byte & !1);

            let msg = locale
                .security_mac_multicast_msg
                .replacen("{}", &octet_hex, 1)
                .replacen("{}", last_digit, 1)
                .replacen("{}", &fixed_octet, 1);

            return Some(
                ValidationError::new(&locale.security_mac_multicast, &msg)
                    .with_rule("security.mac.multicast"),
            );
        }
    }

    None
}

pub fn check_mac_info(mac: &str, locale: &Locale) -> Option<ValidationError> {
    if check_mac_security(mac, locale).is_some() {
        return None;
    }

    let clean = mac.replace([':', '-', '.'], "").to_ascii_lowercase();

    // OUI и LAA-бит в начале адреса актуальны только для EUI-48 (12 hex) и EUI-64 (16 hex)
    if clean.len() != 12 && clean.len() != 16 {
        return None;
    }

    let b1 = clean.get(0..2)?;
    let b2 = clean.get(2..4)?;
    let b3 = clean.get(4..6)?;

    let oui_formatted = format!("{}:{}:{}", b1, b2, b3).to_uppercase();

    if let Some((vendor, _)) = lookup_mac_vendor(&clean) {
        let title = locale.info_mac_vendor.replacen("{}", vendor, 1);
        let msg = locale
            .info_mac_vendor_msg
            .replacen("{}", &oui_formatted, 1)
            .replacen("{}", vendor, 1);
        return Some(ValidationError::new(&title, &msg).with_category("mac"));
    }

    if let Ok(first_byte) = u8::from_str_radix(b1, 16) {
        if (first_byte & 0b0000_0001) == 0 && (first_byte & 0b0000_0010) != 0 {
            let msg = locale
                .info_mac_laa_msg
                .replacen("{}", &format!("0x{:02X}", first_byte), 1);
            return Some(ValidationError::new(&locale.info_mac_laa, &msg).with_category("mac"));
        }
    }

    None
}

// ==========================================
// 4. UUID (Безопасность и RFC 9562)
// ==========================================
pub fn check_uuid_security(uuid: &str, locale: &Locale) -> Option<ValidationError> {
    let lower = uuid.to_ascii_lowercase();

    // 1. Nil UUID (все нули)
    if lower == "00000000-0000-0000-0000-000000000000" {
        return Some(
            ValidationError::new(&locale.security_uuid_nil, &locale.security_uuid_nil_msg)
                .with_rule("security.uuid.nil"),
        );
    }

    // 2. Max / Omni UUID (все F)
    if lower == "ffffffff-ffff-ffff-ffff-ffffffffffff" {
        return Some(
            ValidationError::new(&locale.security_uuid_max, &locale.security_uuid_max_msg)
                .with_rule("security.uuid.max"),
        );
    }

    // UUID состоит только из ASCII-hex и дефисов. Не-ASCII вход не срезаем по байтам,
    // иначе возможна паника на не-char-boundary.
    if !lower.is_ascii() {
        return None;
    }

    let bytes = lower.as_bytes();
    if bytes.len() != 36 {
        return None;
    }

    let version_char = bytes[14] as char; // 1-й символ 3-й группы (xxxxxxxx-xxxx-Vxxx-...)
    let variant_char = bytes[19] as char; // 1-й символ 4-й группы (xxxxxxxx-xxxx-xxxx-Nxxx-...)

    // 3. Проверка Variant (по RFC 9562 §4.1 должен быть 8, 9, a или b)
    if !matches!(variant_char, '8' | '9' | 'a' | 'b') {
        let variant_desc = match variant_char {
            '0'..='7' => locale.security_uuid_variant_ncs.as_str(),
            'c' | 'd' => locale.security_uuid_variant_com.as_str(),
            _ => locale.security_uuid_variant_reserved.as_str(),
        };
        let detail = format!("'{}' — {}", variant_char, variant_desc);
        return Some(
            ValidationError::new(
                &locale.security_uuid_variant,
                &locale.security_uuid_variant_msg.replacen("{}", &detail, 1),
            )
            .with_rule("security.uuid.variant"),
        );
    }

    // 4. UUIDv1 и UUIDv6: утечка MAC-адреса (или случайного node ID) и времени создания (RFC 9562 §5.1 / §5.6)
    if version_char == '1' || version_char == '6' {
        let (ver_label, rfc_section) = if version_char == '1' {
            ("UUIDv1", "§5.1")
        } else {
            ("UUIDv6", "§5.6")
        };

        let node = &lower[24..36];
        let mac = format!(
            "{}:{}:{}:{}:{}:{}",
            &node[0..2],
            &node[2..4],
            &node[4..6],
            &node[6..8],
            &node[8..10],
            &node[10..12]
        )
        .to_uppercase();

        let timestamp_str = decode_uuid_v1_v6_timestamp(&lower, version_char)
            .unwrap_or_else(|| locale.common_unknown_timestamp.clone());

        let is_random_node = u8::from_str_radix(&node[0..2], 16)
            .map(|b| (b & 1) == 1)
            .unwrap_or(false);

        let mac_display = if !is_random_node {
            if let Some((vendor, _)) = lookup_mac_vendor(node) {
                format!("{} — {}", mac, vendor)
            } else if u8::from_str_radix(&node[0..2], 16)
                .map(|b| (b & 0b10) != 0)
                .unwrap_or(false)
            {
                format!("{} — {}", mac, locale.security_uuid_laa_virtual)
            } else {
                format!("{} — UAA", mac)
            }
        } else {
            mac
        };

        let (title_tmpl, msg_tmpl) = if is_random_node {
            (
                &locale.security_uuid_v1_rand,
                &locale.security_uuid_v1_rand_msg,
            )
        } else {
            (&locale.security_uuid_v1, &locale.security_uuid_v1_msg)
        };

        let title = title_tmpl.replacen("{}", ver_label, 1);
        let msg = msg_tmpl
            .replacen("{}", ver_label, 1)
            .replacen("{}", &mac_display, 1)
            .replacen("{}", &timestamp_str, 1)
            .replacen("{}", rfc_section, 1);

        let rule = if is_random_node {
            "security.uuid.v1_rand"
        } else {
            "security.uuid.v1"
        };
        return Some(ValidationError::new(&title, &msg).with_rule(rule));
    }

    // 5. UUIDv2 (DCE Security): UID/GID + timestamp
    if version_char == '2' {
        return Some(
            ValidationError::new(
                &locale.security_uuid_v2,
                &locale.security_uuid_v2_msg.replacen("{}", uuid, 1),
            )
            .with_rule("security.uuid.v2"),
        );
    }

    // 6. UUIDv3 (MD5) и UUIDv5 (SHA-1): детерминированные хэш-UUID
    if version_char == '3' || version_char == '5' {
        let algo = if version_char == '3' {
            "UUIDv3 (MD5)"
        } else {
            "UUIDv5 (SHA-1)"
        };
        return Some(
            ValidationError::info(
                &locale.security_uuid_hash_based.replacen("{}", algo, 1),
                &locale.security_uuid_hash_based_msg.replacen("{}", algo, 1),
            )
            .with_rule("security.uuid.hash_based"),
        );
    }

    // 6. UUIDv4: детектор ручных заглушек, низкой энтропии и примеров из документации (CWE-330)
    if version_char == '4' {
        // Знаменитые UUID из документации и RFC-примеров
        let known_doc_uuid = match lower.as_str() {
            "550e8400-e29b-41d4-a716-446655440000" => {
                Some(locale.security_uuid_doc_rfc4122_wikipedia.as_str())
            }
            "123e4567-e89b-12d3-a456-426614174000" => {
                Some(locale.security_uuid_doc_wikipedia_openapi.as_str())
            }
            "f47ac10b-58cc-4372-a567-0e02b2c3d479" => {
                Some(locale.security_uuid_doc_rfc4122_example.as_str())
            }
            _ => None,
        };

        if let Some(doc_name) = known_doc_uuid {
            let detail = format!("{} ({})", uuid, doc_name);
            return Some(
                ValidationError::new(
                    &locale.security_uuid_dummy,
                    &locale.security_uuid_dummy_msg.replacen("{}", &detail, 1),
                )
                .with_rule("security.uuid.dummy"),
            );
        }

        // Собираем 30 случайных hex-символов (исключая символ версии [14] и варианта)
        let mut random_hex = String::with_capacity(30);
        for (idx, ch) in lower.chars().enumerate() {
            if ch != '-' && idx != 14 && idx != 19 {
                random_hex.push(ch);
            }
        }

        let unique_chars = {
            let mut seen = [false; 16];
            for b in random_hex.bytes() {
                let nibble = match b {
                    b'0'..=b'9' => (b - b'0') as usize,
                    b'a'..=b'f' => (b - b'a' + 10) as usize,
                    _ => 0,
                };
                seen[nibble] = true;
            }
            seen.iter().filter(|&&x| x).count()
        };

        let zero_count = random_hex.bytes().filter(|&b| b == b'0').count();
        let is_sequential = random_hex.starts_with("123456781234")
            || random_hex.starts_with("abcdef")
            || random_hex.ends_with("1234567890ab")
            || random_hex.ends_with("abcdef123456");

        // В настоящем случайном UUIDv4 обычно 12–16 уникальных hex-цифр из 16; <= 4 или >= 22 нулей = ручная заглушка
        if unique_chars <= 4 || zero_count >= 22 || is_sequential {
            let detail = format!(
                "{} ({})",
                uuid,
                locale
                    .security_uuid_dummy_detail
                    .replacen("{}", &unique_chars.to_string(), 1)
            );
            return Some(
                ValidationError::new(
                    &locale.security_uuid_dummy,
                    &locale.security_uuid_dummy_msg.replacen("{}", &detail, 1),
                )
                .with_rule("security.uuid.dummy"),
            );
        }
    }

    // 7. UUIDv7: проверка на нулевую метку времени (1970) или дату из далёкого будущего (Clock Skew)
    if version_char == '7' {
        if let Some((unix_ms, formatted_utc)) = decode_uuid_v7_timestamp(&lower) {
            // Динамический расчёт: текущее время + 1 год запаса (вместо хардкода 2030)
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let future_limit = now_ms.saturating_add(365 * 24 * 3600 * 1000); // +1 год

            if unix_ms == 0 || unix_ms > future_limit {
                let detail = format!("{} ({})", uuid, formatted_utc);
                return Some(
                    ValidationError::new(
                        &locale.security_uuid_v7_time,
                        &locale.security_uuid_v7_time_msg.replacen("{}", &detail, 1),
                    )
                    .with_rule("security.uuid.v7_time"),
                );
            }
        }
    }
    None
}

// Информационная карточка для Hover (UUIDv7 и UUIDv4)
pub fn check_uuid_info(uuid: &str, locale: &Locale) -> Option<ValidationError> {
    // Если сработало предупреждение безопасности (шаблонный UUIDv4 или сбитое время UUIDv7) — не дублируем противоречивое Info
    if check_uuid_security(uuid, locale).map_or(false, |w| !w.is_info) {
        return None;
    }

    let lower = uuid.to_ascii_lowercase();
    if lower.len() != 36 {
        return None;
    }

    let bytes = lower.as_bytes();
    let version_char = bytes[14] as char;
    let variant_char = bytes[19] as char;

    if !matches!(variant_char, '8' | '9' | 'a' | 'b') {
        return None;
    }

    if version_char == '7' {
        let (unix_ms, formatted_utc) = decode_uuid_v7_timestamp(&lower)?;
        let msg = locale
            .info_uuid_v7_msg
            .replacen("{}", &formatted_utc, 1)
            .replacen("{}", &unix_ms.to_string(), 1);
        return Some(ValidationError::new(&locale.info_uuid_v7, &msg).with_category("uuid"));
    }

    if version_char == '4' {
        return Some(
            ValidationError::new(&locale.info_uuid_v4, &locale.info_uuid_v4_msg)
                .with_category("uuid"),
        );
    }

    if version_char == '8' {
        return Some(
            ValidationError::new(&locale.info_uuid_v8, &locale.info_uuid_v8_msg)
                .with_category("uuid"),
        );
    }
    None
}

// ==========================================
// 6. CIDR (Опасные подсети)
// ==========================================
pub fn check_cidr_security(cidr: &str, locale: &Locale) -> Option<ValidationError> {
    let (ip_part, prefix_str) = cidr.split_once('/')?;
    let prefix: u32 = prefix_str.parse().ok()?;
    // ==========================================
    // 0. ПРОВЕРКА ОБФУСКАЦИИ И WILDCARD DNS (ДО СТАНДАРТНОГО ПАРСИНГА!)
    // ==========================================

    // 0.1. Пробуем распарсить обфусцированный IPv4 (decimal, hex, octal, short-form)
    if let Some(obf_ip) = parse_obfuscated_ipv4(ip_part) {
        return Some(
            ValidationError::new(
                &locale
                    .security_ssrf_obfuscated_ip
                    .replacen("{}", ip_part, 1),
                &locale
                    .security_ssrf_obfuscated_ip_msg
                    .replacen("{}", ip_part, 1)
                    .replacen("{}", &obf_ip.to_string(), 1),
            )
            .with_rule("security.cidr.obfuscated_ip"),
        );
    }

    // 0.2. Проверяем wildcard DNS (nip.io, sslip.io и т.д.)
    if let Some((extracted_ip, _provider)) = extract_embedded_ssrf_ip(&ip_part.to_ascii_lowercase())
    {
        let is_flagged = is_private_or_special_ip(&extracted_ip)
            || check_ssrf_risk(&extracted_ip, locale).map_or(false, |w| !w.is_info);
        if is_flagged {
            return Some(
                ValidationError::new(
                    &locale.security_ssrf_wildcard_dns.replacen("{}", ip_part, 1),
                    &locale
                        .security_ssrf_wildcard_dns_msg
                        .replacen("{}", ip_part, 1)
                        .replacen("{}", &extracted_ip, 1),
                )
                .with_rule("security.cidr.wildcard_dns"),
            );
        }
    }

    // 1. IPv4 CIDR
    if let Ok(ipv4) = ip_part.parse::<std::net::Ipv4Addr>() {
        if prefix > 32 {
            return None;
        }
        let ip_u32 = u32::from(ipv4);
        let octets = ipv4.octets();

        // 1.1. Если это одиночный хост (/32) — сразу проверяем на точные облачные метаданные и SSRF!
        if prefix == 32 {
            return check_ssrf_risk(ip_part, locale);
        }

        // 1.2. Весь интернет (/0)
        if prefix == 0 {
            return Some(
                ValidationError::new(
                    &crate::utils::fmt_msg(&locale.security_cidr_any, &[cidr]),
                    &crate::utils::fmt_msg(&locale.security_cidr_any_msg, &[cidr]),
                )
                .with_rule("security.cidr.any"),
            );
        }

        // 1.3. Слишком широкая подсеть (< /8)
        if prefix < 8 {
            let host_bits = 32 - prefix;
            let count_str = format_with_spaces(1u64 << host_bits);
            return Some(
                ValidationError::new(
                    &crate::utils::fmt_msg(&locale.security_cidr_too_large, &[cidr]),
                    &crate::utils::fmt_msg(
                        &locale.security_cidr_too_large_msg,
                        &[cidr, &count_str],
                    ),
                )
                .with_rule("security.cidr.too_large"),
            );
        }
        // 1.3.5. Проверка, не накрывает ли подсеть критические IMDS / шлюзы оркестраторов (например, 169.254.169.0/24 или 10.96.0.0/16)
        let host_mask = ipv4_host_mask(prefix as u8);
        let net_start = ip_u32 & !host_mask;
        let net_end = net_start | host_mask;

        for (target_octets, desc) in CLOUD_METADATA_V4 {
            let target_u32 = u32::from(std::net::Ipv4Addr::from(*target_octets));
            if target_u32 >= net_start && target_u32 <= net_end {
                let target_ip = std::net::Ipv4Addr::from(target_u32);
                let detail = format!("{} -> {} ({})", cidr, target_ip, desc);
                return Some(
                    ValidationError::new(
                        &locale.security_cloud_metadata,
                        &locale
                            .security_cloud_metadata_msg
                            .replacen("{}", &detail, 1)
                            .replacen("{}", imds_standard_for_v4(*target_octets), 1),
                    )
                    .with_rule("security.cidr.metadata"),
                );
            }
        }

        // 1.4. Спец-подсети (Link-Local, Loopback, CGNAT)
        if octets[0] == 169 && octets[1] == 254 {
            return Some(
                ValidationError::new(
                    &locale.security_cidr_link_local,
                    &crate::utils::fmt_msg(&locale.security_cidr_link_local_msg, &[cidr]),
                )
                .with_rule("security.cidr.link_local"),
            );
        }
        // 127.0.0.0/8 — локальная петля, не SSRF.
        if octets[0] == 100 && (octets[1] >= 64 && octets[1] <= 127) {
            return Some(
                ValidationError::new(
                    &locale.security_cidr_cgnat,
                    &crate::utils::fmt_msg(&locale.security_cidr_cgnat_msg, &[cidr]),
                )
                .with_rule("security.cidr.cgnat"),
            );
        }

        // 1.5. Ненулевые биты хоста (192.168.1.42/24 -> 192.168.1.0/24)
        if (ip_u32 & host_mask) != 0 {
            let network_ip = std::net::Ipv4Addr::from(net_start);
            let suggested = format!("{}/{}", network_ip, prefix);
            return Some(
                ValidationError::new(
                    &locale.security_cidr_host_bits,
                    &crate::utils::fmt_msg(
                        &locale.security_cidr_host_bits_msg,
                        &[cidr, &suggested],
                    ),
                )
                .with_rule("security.cidr.host_bits"),
            );
        }
    }

    // 2. IPv6 CIDR
    if let Ok(ipv6) = ip_part.parse::<std::net::Ipv6Addr>() {
        if prefix > 128 {
            return None;
        }
        let ip_u128 = u128::from(ipv6);
        let segs = ipv6.segments();

        // 2.1. Если это одиночный IPv6-хост (/128) — сразу отдаём в check_ssrf_risk (поймает fd00:ec2::254/128 и др.)
        if prefix == 128 {
            return check_ssrf_risk(ip_part, locale);
        }

        // 2.2. Весь интернет IPv6 (/0)
        if prefix == 0 {
            return Some(
                ValidationError::new(
                    &crate::utils::fmt_msg(&locale.security_cidr_any, &[cidr]),
                    &crate::utils::fmt_msg(&locale.security_cidr_any_msg, &[cidr]),
                )
                .with_rule("security.cidr.any"),
            );
        }

        // 2.3. Слишком широкая подсеть (< /16, кроме официальных корневых блоков IANA)
        let is_official_iana = matches!(
            (segs[0], prefix),
            (0x2000, 3) | (0xfc00, 7) | (0xfe80, 10) | (0xff00, 8)
        );
        let is_ula = (segs[0] & 0xfe00) == 0xfc00;

        if prefix < 16 && !is_official_iana && !is_ula {
            let host_bits = 128 - prefix;
            let count_str = format!("2^{}", host_bits);
            return Some(
                ValidationError::new(
                    &crate::utils::fmt_msg(&locale.security_cidr_too_large, &[cidr]),
                    &crate::utils::fmt_msg(
                        &locale.security_cidr_too_large_msg,
                        &[cidr, &count_str],
                    ),
                )
                .with_rule("security.cidr.too_large"),
            );
        }

        // 2.3.5. Проверка, не накрывает ли IPv6-подсеть AWS EC2 Metadata (fd00:ec2::254)
        let host_mask = ipv6_host_mask(prefix as u8);
        let net_start = ip_u128 & !host_mask;
        let net_end = net_start | host_mask;

        for (target_v6, desc) in CLOUD_METADATA_V6 {
            let target_u128 = u128::from(*target_v6);
            if target_u128 >= net_start && target_u128 <= net_end {
                let detail = format!("{} -> {} ({})", cidr, target_v6, desc);
                return Some(
                    ValidationError::new(
                        &locale.security_cloud_metadata,
                        &locale
                            .security_cloud_metadata_msg
                            .replacen("{}", &detail, 1)
                            .replacen("{}", "RFC 4193 (Unique Local Address fc00::/7)", 1),
                    )
                    .with_rule("security.cidr.metadata"),
                );
            }
        }

        // 2.4. IPv6 Link-Local подсеть (fe80::/10 и подсети внутри неё)
        if ipv6.is_unicast_link_local() {
            return Some(
                ValidationError::new(
                    &locale.security_cidr_link_local,
                    &crate::utils::fmt_msg(&locale.security_cidr_link_local_msg, &[cidr]),
                )
                .with_rule("security.cidr.link_local"),
            );
        }

        // 2.5. Ненулевые биты хоста в IPv6 CIDR
        if (ip_u128 & host_mask) != 0 {
            let network_ip = std::net::Ipv6Addr::from(net_start);
            let suggested = format!("{}/{}", network_ip, prefix);
            return Some(
                ValidationError::new(
                    &locale.security_cidr_host_bits,
                    &crate::utils::fmt_msg(
                        &locale.security_cidr_host_bits_msg,
                        &[cidr, &suggested],
                    ),
                )
                .with_rule("security.cidr.host_bits"),
            );
        }
    }

    // 3. Базовые SSRF/документационные проверки для оставшихся подсетей (192.0.2.0/24, 2001:db8::/32 и др.)
    check_ssrf_risk(ip_part, locale)
}

// ==========================================
// 7. PORT (Безопасность)
// ==========================================
pub fn check_port_security(port_str: &str, locale: &Locale) -> Option<ValidationError> {
    if let Ok(port) = port_str.parse::<u16>() {
        // 0. Пасхалки по легендарным шуточным RFC (IETF April 1st RFCs)
        match port {
            // RFC 2324: HTCPCP (кофеварка) + код 418 (чайник)
            418 | 2324 => {
                let (title, msg, rule) = if port == 418 {
                    (
                        &locale.security_port_teapot,
                        &locale.security_port_teapot_msg,
                        "security.port.teapot",
                    )
                } else {
                    (
                        &locale.security_port_coffee,
                        &locale.security_port_coffee_msg,
                        "security.port.coffee",
                    )
                };
                return Some(ValidationError::new(title, msg).with_rule(rule));
            }
            // RFC 1149 / 2549: IP over Avian Carriers (голубиная почта + QoS)
            1149 | 2549 => {
                let p_str = port.to_string();
                return Some(
                    ValidationError::new(
                        &locale.security_port_pigeon.replacen("{}", &p_str, 1),
                        &locale.security_port_pigeon_msg.replacen("{}", &p_str, 1),
                    )
                    .with_rule("security.port.pigeon"),
                );
            }
            // RFC 3514: The Security Flag in the IPv4 Header (Evil Bit)
            3514 => {
                return Some(
                    ValidationError::new(
                        &locale.security_port_evil,
                        &locale.security_port_evil_msg,
                    )
                    .with_rule("security.port.evil"),
                );
            }
            // RFC 1925: The Twelve Networking Truths (12 фундаментальных истин сетей)
            1925 => {
                return Some(
                    ValidationError::new(
                        &locale.security_port_truths,
                        &locale.security_port_truths_msg,
                    )
                    .with_rule("security.port.truths"),
                );
            }
            _ => {}
        }

        // 1. Порт 0
        if port == 0 {
            return Some(
                ValidationError::new(&locale.security_port_zero, &locale.security_port_zero_msg)
                    .with_rule("security.port.zero"),
            );
        }

        // Стандартные веб-порты не являются рискованными.
        if matches!(port, 80 | 443) {
            return None;
        }

        // 2. Привилегированные системные порты (< 1024) + IANA сервис
        if port < 1024 {
            let service = match port {
                20 | 21 => Some("FTP"),
                22 => Some("SSH"),
                23 => Some("Telnet"),
                25 => Some("SMTP"),
                53 => Some("DNS"),
                67 | 68 => Some("DHCP"),
                69 => Some("TFTP"),
                80 => Some("HTTP"),
                110 => Some("POP3"),
                123 => Some("NTP"),
                135 | 137 | 138 | 139 => Some("NetBIOS / Windows RPC"),
                143 => Some("IMAP"),
                161 | 162 => Some("SNMP"),
                389 => Some("LDAP"),
                443 => Some("HTTPS"),
                445 => Some("SMB / CIFS"),
                512 | 513 | 514 => Some("rsh / rlogin / syslog"),
                636 => Some("LDAPS"),
                993 => Some("IMAPS"),
                995 => Some("POP3S"),
                _ => None,
            };

            let port_detail = match service {
                Some(srv) => format!("{} ({})", port, srv),
                None => port.to_string(),
            };

            // Для явно небезопасных незашифрованных протоколов можно выдать отдельное уточнение
            let is_cleartext = matches!(port, 20 | 21 | 23 | 69 | 110 | 143 | 389 | 512 | 513);
            if is_cleartext {
                return Some(
                    ValidationError::new(
                        &locale.security_port_cleartext,
                        &locale
                            .security_port_cleartext_msg
                            .replacen("{}", &port_detail, 1),
                    )
                    .with_rule("security.port.cleartext"),
                );
            }

            return Some(
                ValidationError::new(
                    &locale.security_port_privileged,
                    &locale
                        .security_port_privileged_msg
                        .replacen("{}", &port_detail, 1),
                )
                .with_rule("security.port.privileged"),
            );
        }

        // 3. Критически опасные порты управления / БД без защиты по умолчанию (1024..=49151)
        let dangerous_service = match port {
            2375 | 2376 => Some("Docker Daemon API"),
            2379 => Some("etcd Client API"),
            3306 => Some("MySQL"),
            3389 => Some("RDP"),
            5432 => Some("PostgreSQL"),
            5900 => Some("VNC"),
            6379 => Some("Redis"),
            6443 => Some("Kubernetes API"),
            8200 => Some("HashiCorp Vault"),
            8500 => Some("HashiCorp Consul"),
            9200 => Some("Elasticsearch"),
            10250 => Some("Kubelet API"),
            11211 => Some("Memcached"),
            1433 => Some("Microsoft SQL Server"),
            27017 => Some("MongoDB"),
            _ => None,
        };

        if let Some(srv) = dangerous_service {
            let detail = format!("{} ({})", port, srv);
            return Some(
                ValidationError::new(
                    &locale.security_port_dangerous,
                    &locale
                        .security_port_dangerous_msg
                        .replacen("{}", &detail, 1),
                )
                .with_rule("security.port.dangerous"),
            );
        }

        // 4. Эфемерные динамические порты (49152 - 65535)
        if port >= 49152 {
            return Some(
                ValidationError::new(
                    &locale.security_port_ephemeral,
                    &locale
                        .security_port_ephemeral_msg
                        .replacen("{}", &port.to_string(), 1),
                )
                .with_rule("security.port.ephemeral"),
            );
        }
    }
    None
}

// ==========================================
// 8. REGEX (Безопасность: ReDoS, якоря, жадность, неэкранированная точка)
// ==========================================
pub fn check_regex_security(pattern: &str, locale: &Locale) -> Option<ValidationError> {
    static REDOS_OVERLAP_ALT: OnceLock<Regex> = OnceLock::new();
    static UNESCAPED_TLD_DOT: OnceLock<Regex> = OnceLock::new();

    // 1.1. ReDoS: Вложенные неограниченные квантификаторы на любой глубине скобок — (a+)+, (\w+\s?)*, ((ab)+)+, (.*)+
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'(' {
            // Ищем парную закрывающую ')' с учётом вложенности и [...]
            let start = i;
            let mut depth = 1usize;
            let mut in_class = false;
            let mut j = i + 1;
            let mut has_inner_quant = false;

            while j < bytes.len() && depth > 0 {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'[' && !in_class {
                    in_class = true;
                    j += 1;
                    continue;
                }
                if bytes[j] == b']' && in_class {
                    in_class = false;
                    j += 1;
                    continue;
                }
                if !in_class {
                    if bytes[j] == b'(' {
                        depth += 1;
                    } else if bytes[j] == b')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    } else if bytes[j] == b'+' || bytes[j] == b'*' {
                        has_inner_quant = true;
                    } else if bytes[j] == b'{' {
                        // Проверяем {n,} (бесконечный диапазон)
                        if let Some(close_brace) = pattern[j..].find('}') {
                            let inside = &pattern[j + 1..j + close_brace];
                            if inside.ends_with(',') {
                                has_inner_quant = true;
                            }
                        }
                    }
                }
                j += 1;
            }

            // Если нашли закрывающую ')' — проверяем, стоит ли после неё неограниченный квантификатор (+, *, {n,})
            if depth == 0 && j + 1 < bytes.len() {
                let mut k = j + 1;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                let has_outer_quant = if k < bytes.len() {
                    if bytes[k] == b'+' || bytes[k] == b'*' {
                        true
                    } else if bytes[k] == b'{' {
                        pattern[k..]
                            .find('}')
                            .map(|cb| pattern[k + 1..k + cb].ends_with(','))
                            .unwrap_or(false)
                    } else {
                        false
                    }
                } else {
                    false
                };

                let group_str = &pattern[start..=j];
                // Исключаем безопасные списки с разделителем в начале вроде (\.[a-z0-9-]+)+
                let starts_with_escaped_delim = group_str.starts_with(r"(\.")
                    || group_str.starts_with(r"(?:\.")
                    || group_str.starts_with(r"(\/")
                    || group_str.starts_with(r"(?:\/");

                if has_outer_quant
                    && !starts_with_escaped_delim
                    && (has_inner_quant || group_str == "(.)" || group_str == "(?:.)")
                {
                    return Some(
                        ValidationError::new(
                            &locale.security_regex_redos,
                            &locale.security_regex_redos_msg.replacen("{}", group_str, 1),
                        )
                        .with_rule("security.regex.redos"),
                    );
                }
            }
        }
        i += 1;
    }

    // 1.2. ReDoS: Пересекающиеся ветки внутри группы с квантификатором — (\w|\d)+, (a|aa)+, (a|a?)+
    let redos_alt = REDOS_OVERLAP_ALT.get_or_init(|| {
        Regex::new(
            r"\((?:\?:)?(?:(?:[^()|]+\|)*(?:\\w|\\d|\[[^\]]+\])\|(?:[^()|]*)(?:\\w|\\d|\[[^\]]+\])[^()]*|[a-zA-Z0-9_]+\|[a-zA-Z0-9_?+*]+)\)\s*(?:[+*]|\{\d+,\})"
        ).unwrap()
    });
    if let Some(mat) = redos_alt.find(pattern) {
        return Some(
            ValidationError::new(
                &locale.security_regex_redos,
                &locale
                    .security_regex_redos_msg
                    .replacen("{}", mat.as_str(), 1),
            )
            .with_rule("security.regex.redos"),
        );
    }

    // 2. Отсутствие якорей (^ и $) + вычисляем готовое исправление!
    let has_start = pattern.starts_with('^');
    let has_end = if let Some(before_dollar) = pattern.strip_suffix('$') {
        before_dollar
            .chars()
            .rev()
            .take_while(|&c| c == '\\')
            .count()
            % 2
            == 0
    } else {
        false
    };

    if !has_start || !has_end {
        let fixed = format!(
            "{}{}{}",
            if has_start { "" } else { "^" },
            pattern,
            if has_end { "" } else { "$" }
        );
        return Some(
            ValidationError::new(
                &locale.security_regex_no_anchors,
                &locale
                    .security_regex_no_anchors_msg
                    .replacen("{}", &fixed, 1),
            )
            .with_rule("security.regex.no_anchors"),
        );
    }

    // 2.1. Ловушка с '|' на верхнем уровне без группировки: ^admin|user$
    let inner = &pattern[1..pattern.len() - 1];
    let mut paren_depth = 0usize;
    let mut in_char_class = false;
    let mut escaped = false;
    let mut has_top_level_alt = false;

    for ch in inner.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '[' && !in_char_class {
            in_char_class = true;
            continue;
        }
        if ch == ']' && in_char_class {
            in_char_class = false;
            continue;
        }
        if !in_char_class {
            match ch {
                '(' => paren_depth += 1,
                ')' => paren_depth = paren_depth.saturating_sub(1),
                '|' if paren_depth == 0 => {
                    has_top_level_alt = true;
                    break;
                }
                _ => {}
            }
        }
    }

    if has_top_level_alt {
        let fixed = format!("^({})$", inner);
        return Some(
            ValidationError::new(
                &locale.security_regex_no_anchors,
                &locale
                    .security_regex_no_anchors_msg
                    .replacen("{}", &fixed, 1),
            )
            .with_rule("security.regex.no_anchors"),
        );
    }

    // 3. Неэкранированная точка перед доменом/зоной
    let unescaped_dot = UNESCAPED_TLD_DOT.get_or_init(|| {
        Regex::new(
            r"[a-zA-Z0-9-]+\.(com|net|org|ru|io|dev|app|local|localdomain|internal|lan|gov|edu)\b",
        )
        .unwrap()
    });
    if let Some(mat) = unescaped_dot.find(pattern) {
        let bad = mat.as_str();
        let fixed = bad.replacen('.', r"\.", 1);
        return Some(
            ValidationError::new(
                &locale.security_regex_unescaped_dot,
                &locale
                    .security_regex_unescaped_dot_msg
                    .replacen("{}", bad, 1)
                    .replacen("{}", &fixed, 1),
            )
            .with_rule("security.regex.unescaped_dot"),
        );
    }

    None
}

// ==========================================
// 9. URL / URI (SAST: опасные схемы, креды, открытый HTTP, SSRF, порты)
// ==========================================
pub fn check_url_security(raw_url: &str, locale: &Locale) -> Option<ValidationError> {
    if let Some(ch) = raw_url.chars().find(|c| c.is_control()) {
        let code = format!("U+{:04X}", ch as u32);
        return Some(
            ValidationError::new(
                &locale.url_encoded_control,
                &locale.url_encoded_control_msg.replacen("{}", &code, 1),
            )
            .with_rule("security.url.encoded_control"),
        );
    }
    if let Some(encoded) = crate::validators::find_encoded_control(raw_url) {
        return Some(
            ValidationError::new(
                &locale.url_encoded_control,
                &locale.url_encoded_control_msg.replacen("{}", &encoded, 1),
            )
            .with_rule("security.url.encoded_control"),
        );
    }

    let trimmed = raw_url.trim();
    let parsed = parse_url_parts(trimmed).ok()?;
    let scheme_lower = parsed.scheme.to_ascii_lowercase();

    // 0. Обратный слэш до первого `/`, `?` или `#` (в authority)
    if let Some((_, after_scheme)) = trimmed.split_once("://") {
        let authority_end = after_scheme
            .find(|c| matches!(c, '/' | '?' | '#'))
            .unwrap_or(after_scheme.len());
        if after_scheme
            .get(..authority_end)
            .map_or(false, |s| s.contains('\\'))
        {
            return Some(
                ValidationError::new(
                    &locale.url_invalid_host,
                    &locale.url_invalid_host_msg.replacen("{}", parsed.host, 1),
                )
                .with_rule("security.url.invalid_host"),
            );
        }
    }

    // 1. Критически опасные схемы (SSRF / LFI / RCE векторы)
    if matches!(
        scheme_lower.as_str(),
        "file" | "gopher" | "dict" | "ldap" | "ldaps" | "tftp" | "ftp" | "jar" | "php" | "expect"
    ) {
        return Some(
            ValidationError::new(
                &locale
                    .security_url_dangerous_scheme
                    .replacen("{}", &scheme_lower, 1),
                &locale
                    .security_url_dangerous_scheme_msg
                    .replacen("{}", &scheme_lower, 1),
            )
            .with_rule("security.url.dangerous_scheme"),
        );
    }

    // 1.1. Положительный allowlist схем: всё остальное — предупреждение.
    if !matches!(scheme_lower.as_str(), "https" | "http" | "ws" | "wss") {
        return Some(
            ValidationError::new(
                &locale
                    .security_url_scheme_not_allowed
                    .replacen("{}", &scheme_lower, 1),
                &locale
                    .security_url_scheme_not_allowed_msg
                    .replacen("{}", &scheme_lower, 1),
            )
            .with_rule("security.url.scheme_not_allowed"),
        );
    }

    // 2. Утечка логина и пароля в URL (user:pass@host — CWE-598 / RFC 3986 §3.2.1)
    if let Some(userinfo) = parsed.userinfo {
        if userinfo.contains(':') {
            let masked = userinfo
                .split_once(':')
                .map(|(user, _)| format!("{}:*****", user))
                .unwrap_or_else(|| userinfo.to_string());
            return Some(
                ValidationError::new(
                    &locale.security_url_credentials,
                    &locale
                        .security_url_credentials_msg
                        .replacen("{}", &masked, 1),
                )
                .with_rule("security.url.credentials"),
            );
        }
    }

    let decoded_host = if parsed.host.contains(':') {
        None
    } else {
        decode_percent_host(parsed.host)
    };
    let host = decoded_host
        .as_deref()
        .map(sanitize_host)
        .unwrap_or_else(|| sanitize_host(parsed.host));
    let host_lower = host.to_ascii_lowercase();

    if !host.is_empty() {
        // 3.1. Сначала проверяем внутренние служебные домены (DNS Rebinding / Cloud Metadata)
        if let Some((desc, standard)) = identify_internal_hostname(&host_lower) {
            let detail = format!("{} ({})", host, desc);
            return Some(
                ValidationError::new(
                    &locale
                        .security_ssrf_internal_host
                        .replacen("{}", &detail, 1),
                    &locale
                        .security_ssrf_internal_host_msg
                        .replacen("{}", &detail, 1)
                        .replacen("{}", standard, 1),
                )
                .with_rule("security.url.internal_host"),
            );
        }

        // 3.2. Потом проверяем OAST/callback домены (Burp, Interactsh).
        //      Сравниваем по границе домена, чтобы `notburpcollaborator.net` не считался OAST.
        if OAST_SUFFIXES
            .iter()
            .any(|suffix| matches_domain_suffix(&host_lower, suffix))
        {
            return Some(
                ValidationError::new(
                    &locale.security_ssrf_oast.replacen("{}", host, 1),
                    &locale.security_ssrf_oast_msg.replacen("{}", host, 1),
                )
                .with_rule("security.url.oast"),
            );
        }

        // 3.3. Только потом — стандартная SSRF-проверка IP
        if let Some(ssrf_warn) = check_ssrf_risk(host, locale) {
            return Some(ssrf_warn);
        }
    }

    // 4. Проверка порта, если он указан в URL (например, :6379 Redis, :2375 Docker, :23 Telnet)
    if let Some(port_str) = parsed.port {
        if let Some(port_warn) = check_port_security(port_str, locale) {
            return Some(port_warn);
        }
    }

    // 5. Незашифрованный HTTP только для публичных хостов.
    if scheme_lower == "http" {
        let is_local = is_private_or_special_ip(&host_lower)
            || matches!(host_lower.as_str(), "localhost" | "localhost.localdomain")
            || matches_domain_suffix(&host_lower, "local")
            || matches_domain_suffix(&host_lower, "internal")
            || matches_domain_suffix(&host_lower, "svc")
            || matches_domain_suffix(&host_lower, "home.arpa");
        if !is_local {
            let suggested = format!("https://{}", raw_url.trim().trim_start_matches("http://"));
            return Some(
                ValidationError::new(
                    &locale.security_url_cleartext_http,
                    &locale
                        .security_url_cleartext_http_msg
                        .replacen("{}", &suggested, 1),
                )
                .with_rule("security.url.cleartext_http"),
            );
        }
    }

    None
}

// Информационная карточка URL для Hover
/// Well-known Valve / Steam port information shown in hover.
pub fn check_port_info(port_str: &str, locale: &Locale) -> Option<ValidationError> {
    let port = port_str.parse::<u16>().ok()?;
    match port {
        27015 => Some(
            ValidationError::info(
                &locale.info_port_valve_game,
                &locale.info_port_valve_game_msg,
            )
            .with_category("port"),
        ),
        27014 | 27016..=27019 => Some(
            ValidationError::info(
                &locale
                    .info_port_valve_extra
                    .replacen("{}", &port.to_string(), 1),
                &locale
                    .info_port_valve_extra_msg
                    .replacen("{}", &port.to_string(), 1),
            )
            .with_category("port"),
        ),
        27020 => Some(
            ValidationError::info(&locale.info_port_sourcetv, &locale.info_port_sourcetv_msg)
                .with_category("port"),
        ),
        27005 => Some(
            ValidationError::info(
                &locale.info_port_steam_client,
                &locale.info_port_steam_client_msg,
            )
            .with_category("port"),
        ),
        26900 => Some(
            ValidationError::info(
                &locale.info_port_steam_dedicated,
                &locale.info_port_steam_dedicated_msg,
            )
            .with_category("port"),
        ),
        _ => None,
    }
}

pub fn check_url_info(raw_url: &str, locale: &Locale) -> Option<ValidationError> {
    if crate::validators::validate_url(raw_url, locale).is_err() {
        return None;
    }
    if check_url_security(raw_url, locale).map_or(false, |w| !w.is_info) {
        return None;
    }

    let parsed = parse_url_parts(raw_url.trim()).ok()?;
    let scheme_upper = parsed.scheme.to_ascii_uppercase();
    let port_display = match parsed.port {
        Some(port) => port.to_string(),
        None => match parsed.scheme.to_ascii_lowercase().as_str() {
            "https" => locale.info_url_port_default.replacen("{}", "443", 1),
            "http" => locale.info_url_port_default.replacen("{}", "80", 1),
            "ws" => locale.info_url_port_default.replacen("{}", "80", 1),
            "wss" => locale.info_url_port_default.replacen("{}", "443", 1),
            _ => locale.info_url_port_none.clone(),
        },
    };

    let mut host_note = parsed.host.to_string();
    if let Some(ip_info) = crate::network_db::check_ip_info(parsed.host, locale) {
        let clean_title = ip_info
            .title
            .split_once(':')
            .map(|(_, rest)| rest.trim())
            .unwrap_or(&ip_info.title);
        host_note = format!("{} ({})", parsed.host, clean_title);
    }

    let path_display = if parsed.path.is_empty() {
        "/"
    } else {
        parsed.path
    };
    let mut msg = locale
        .info_url_parsed_msg
        .replacen("{}", &scheme_upper, 1)
        .replacen("{}", &host_note, 1)
        .replacen("{}", &port_display, 1)
        .replacen("{}", path_display, 1);

    if let Some(port) = parsed.port {
        if let Some(info) = check_port_info(port, locale) {
            msg.push_str("\n\n**");
            msg.push_str(&info.title);
            msg.push_str("**\n\n");
            msg.push_str(&info.message);
        }
    }

    Some(ValidationError::new(&locale.info_url_parsed, &msg).with_category("url"))
}

pub fn check_email_info(raw_email: &str, locale: &Locale) -> Option<ValidationError> {
    if crate::validators::validate_email(raw_email, locale).is_err() {
        return None;
    }

    let trimmed = raw_email.trim().trim_start_matches('\u{FEFF}');
    let address = trimmed.split(',').next()?.trim();
    let (local, domain) = address.split_once('@')?;
    let msg = locale
        .info_email_valid_msg
        .replacen("{}", address, 1)
        .replacen("{}", local, 1)
        .replacen("{}", domain, 1);
    Some(ValidationError::info(&locale.info_email_valid, &msg).with_category("email"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locales::load_locale;

    fn loc() -> Locale {
        load_locale("en")
    }

    #[test]
    fn valve_port_info_is_localized_and_targeted() {
        let locale = loc();
        for (port, needle) in [
            ("27015", "Valve"),
            ("27014", "27014"),
            ("27017", "27017"),
            ("27020", "SourceTV"),
            ("27005", "27005"),
            ("26900", "26900"),
        ] {
            let info = check_port_info(port, &locale).expect("known Valve port");
            assert!(info.is_info);
            assert!(
                info.title.contains(needle) || info.message.contains(needle),
                "port {port} info should mention {needle}: {} / {}",
                info.title,
                info.message
            );
        }
        assert!(check_port_info("8080", &locale).is_none());
        assert!(check_port_info("70000", &locale).is_none());

        let ru = load_locale("ru");
        let info = check_port_info("27015", &ru).expect("localized info");
        assert!(info.title.contains("27015"));
    }

    #[test]
    fn url_info_includes_explicit_valve_port_note() {
        let locale = loc();
        let info = check_url_info("https://example.com:27015/path", &locale).expect("url info");
        assert!(info.message.contains("Valve"));
        let plain = check_url_info("https://example.com/path", &locale).expect("url info");
        assert!(!plain.message.contains("Valve"));
    }

    #[test]
    fn email_info_requires_valid_syntax_and_shows_parts() {
        let locale = loc();
        let info = check_email_info("test@gmail.com", &locale).expect("valid email info");
        assert!(info.is_info);
        assert!(info.title.contains("Email"));
        assert!(info.message.contains("test@gmail.com"));
        assert!(info.message.contains("test"));
        assert!(info.message.contains("gmail.com"));
        assert!(check_email_info("test@gmail", &locale).is_none());
    }

    #[test]
    fn ssrf_normalizes_brackets_zones_and_trailing_dot() {
        let locale = loc();
        assert!(check_ssrf_risk("[::1]", &locale).is_none());
        assert!(check_ssrf_risk("fd00::1", &locale).is_none());
        assert!(check_ssrf_risk("[fd00:ec2::254]", &locale).is_some());
        assert!(check_ssrf_risk("fe80::1%25eth0", &locale).is_some());
        assert!(check_ssrf_risk("169.254.169.254.", &locale).is_some());
        assert!(check_ssrf_risk("[::ffff:169.254.169.254]", &locale).is_some());
    }

    #[test]
    fn teredo_embedded_metadata_is_detected() {
        // 169.254.169.254 == 0xA9FE.A9FE; Teredo stores it inverted.
        let teredo = std::net::Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, !0xA9FE, !0xA9FE);
        let warn = check_ssrf_risk(&teredo.to_string(), &loc()).expect("Teredo IMDS");
        assert!(warn.title.contains("Metadata") || warn.title.contains("SSRF"));
    }

    #[test]
    fn oast_matches_only_on_domain_boundary() {
        let locale = loc();
        assert!(check_url_security("https://x.burpcollaborator.net/", &locale).is_some());
        assert!(check_url_security("https://burpcollaborator.net/", &locale).is_some());
        assert!(check_url_security("https://notburpcollaborator.net/", &locale).is_none());
        assert!(check_url_security("https://abc.trycloudflare.com/", &locale).is_some());
    }

    #[test]
    fn public_wildcard_dns_is_not_flagged() {
        let locale = loc();
        assert!(check_ssrf_risk("8.8.8.8.nip.io", &locale).is_none());
        assert!(check_ssrf_risk("127.0.0.1.nip.io", &locale).is_some());
        assert!(check_ssrf_risk("10-0-0-1.nip.io", &locale).is_some());
        assert!(check_ssrf_risk("make-127.0.0.1-rr.1u.ms", &locale).is_some());
        assert!(check_ssrf_risk("7f000001.7f000001.rbndr.us", &locale).is_some());
    }

    #[test]
    fn url_allowlist_ports_and_cleartext_are_calibrated() {
        let locale = loc();
        assert!(check_url_security("https://example.com", &locale).is_none());
        assert!(check_url_security("ssh://example.com", &locale).is_some());
        assert!(check_port_security("80", &locale).is_none());
        assert!(check_port_security("443", &locale).is_none());
        assert!(check_port_security("6379", &locale).is_some());
        assert!(check_url_security("http://example.com", &locale).is_some());
        assert!(check_url_security("http://localhost", &locale).is_none());
        assert!(check_url_security("http://192.168.1.10", &locale).is_none());
        assert!(check_url_security("http://printer.local", &locale).is_some());
    }

    #[test]
    fn redos_detection_keeps_nested_and_overlap_only() {
        let locale = loc();
        assert!(check_regex_security("^(a+)+$", &locale).is_some());
        assert!(check_regex_security("^(a|aa)+$", &locale).is_some());
        assert!(check_regex_security("^/api/.*$", &locale).is_none());
        assert!(check_regex_security("^.*$", &locale).is_none());
    }

    #[test]
    fn uuid_v2_warns_and_documentation_is_info() {
        let locale = loc();
        let v2 = check_uuid_security("00000000-0000-2000-8000-000000000000", &locale)
            .expect("UUIDv2 warning");
        assert!(!v2.is_info);

        let v3 = check_uuid_security("00000000-0000-3000-8000-000000000000", &locale)
            .expect("UUIDv3 info");
        assert!(v3.is_info);

        let test_net = check_ssrf_risk("192.0.2.1", &locale).expect("TEST-NET info");
        assert!(test_net.is_info);
    }

    #[test]
    fn ipv6_translation_nat64_and_url_evasions_are_caught() {
        let locale = loc();
        assert!(check_ssrf_risk("::ffff:0:127.0.0.1", &locale).is_some());
        assert!(check_ssrf_risk("64:ff9b:1::127.0.0.1", &locale).is_some());
        assert!(check_ssrf_risk("--ffff-a9fe-a9fe.nip.io", &locale).is_some());
        let with_backslash = concat!("https://169.254.169.254", "\\", "latest/meta-data");
        let with_percent = concat!("https://", "%31%36%39", ".254.169.254/");
        let with_tab = concat!("https://169.254.169.", "\t", "254/");
        assert!(check_url_security(with_backslash, &locale).is_some());
        assert!(check_url_security(with_percent, &locale).is_some());
        assert!(check_url_security(with_tab, &locale).is_some());
    }

    #[test]
    fn loopback_distinguishes_common_boundary_and_alt() {
        let locale = loc();
        for common in [
            "127.0.0.1",
            "127.0.0.11",
            "127.0.0.53",
            "127.0.0.54",
            "127.0.1.1",
        ] {
            assert!(check_ssrf_risk(common, &locale).is_none(), "{common}");
        }
        for boundary in ["127.0.0.0", "127.255.255.255"] {
            let warn = check_ssrf_risk(boundary, &locale).expect(boundary);
            assert!(
                warn.title.contains("Boundary"),
                "{boundary}: {}",
                warn.title
            );
        }
        for alt in ["127.0.0.2", "127.255.255.254"] {
            let warn = check_ssrf_risk(alt, &locale).expect(alt);
            assert!(warn.title.contains("Non-Standard"), "{alt}: {}", warn.title);
        }
    }
    #[test]
    fn imds_standard_matches_subnet_rfc() {
        let locale = load_locale("ru");
        for (ip, expected_rfc) in [
            ("169.254.170.2", "RFC 3927"),
            ("100.100.100.200", "RFC 6598"),
            ("192.0.0.192", "RFC 6890"),
            ("10.96.0.1", "RFC 1918"),
            ("fd00:ec2::254", "RFC 4193"),
            ("::ffff:100.100.100.200", "RFC 6598"),
        ] {
            let warn = check_ssrf_risk(ip, &locale).expect(ip);
            println!("=== {ip} ===\n{}\n{}\n", warn.title, warn.message);
            assert!(
                warn.message.contains(expected_rfc),
                "{ip}: expected {expected_rfc}, got:\n{}",
                warn.message
            );
            assert!(
                !warn.message.contains("{}"),
                "{ip}: unreplaced placeholder in:\n{}",
                warn.message
            );
        }
    }
}
