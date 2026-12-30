//! Вспомогательные утилиты для модуля безопасности.
//!
//! Содержит: константы IMDS/OAST, парсеры обфусцированного IPv4 и вшитых IP,
//! идентификатор внутренних хостов, форматтеры MAC/UUID/времени,
//! кэш ReDoS-регексов, безопасные маски CIDR.

use std::net::{Ipv4Addr, Ipv6Addr};

// ==========================================
// Константы
// ==========================================

pub const CLOUD_METADATA_V4: &[([u8; 4], &str)] = &[
    (
        [169, 254, 169, 254],
        "AWS / GCP / Azure / DigitalOcean / OpenStack IMDS",
    ),
    ([169, 254, 170, 2], "AWS ECS Task Metadata"),
    ([169, 254, 170, 23], "AWS ECS Task Metadata"),
    ([168, 63, 129, 16], "Microsoft Azure WireServer / DNS"),
    ([100, 100, 100, 200], "Alibaba Cloud Metadata"),
    ([100, 100, 2, 136], "Alibaba Cloud Metadata"),
    ([100, 100, 2, 138], "Alibaba Cloud Metadata"),
    (
        [192, 0, 0, 192],
        "Oracle Cloud Infrastructure / OCI Metadata",
    ),
    ([100, 125, 1, 250], "Huawei Cloud Metadata"),
    ([100, 125, 129, 250], "Huawei Cloud Metadata"),
    ([183, 60, 83, 19], "Tencent Cloud Metadata"),
    ([183, 60, 82, 98], "Tencent Cloud Metadata"),
    ([10, 96, 0, 1], "Kubernetes Default API Service / ClusterIP"),
    ([172, 17, 0, 1], "Docker Bridge Gateway"),
    ([172, 18, 0, 1], "Docker Bridge Gateway"),
    ([192, 168, 65, 1], "Docker Desktop Host Gateway"),
    ([192, 168, 65, 2], "Docker Desktop Host Gateway"),
    ([192, 168, 49, 1], "Minikube VM Gateway"),
    ([192, 168, 99, 100], "Minikube VM Gateway"),
];

pub const CLOUD_METADATA_V6: &[(Ipv6Addr, &str)] = &[(
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    "AWS EC2 IPv6 IMDS",
)];

/// Известные OAST / SSRF-callback домены (Burp, Interactsh, Canarytokens, ngrok).
pub const OAST_SUFFIXES: &[&str] = &[
    "burpcollaborator.net",
    "oastify.com",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "interact.sh",
    "canarytokens.com",
    "requestbin.net",
    "ngrok-free.app",
    "ngrok-free.dev",
    "ngrok.io",
    "trycloudflare.com",
    "loca.lt",
    "localtunnel.me",
    "webhook.site",
    "ceye.io",
    "dnslog.cn",
    "requestrepo.com",
];

/// Подбирает точный RFC подсети для адреса из `CLOUD_METADATA_V4`.
pub fn imds_standard_for_v4(o: [u8; 4]) -> &'static str {
    if o[0] == 169 && o[1] == 254 {
        "RFC 3927 (Link-Local 169.254.0.0/16)"
    } else if o[0] == 100 && (64..=127).contains(&o[1]) {
        "RFC 6598 (Shared Address Space 100.64.0.0/10)"
    } else if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        "RFC 6890 (IETF Protocol Assignments 192.0.0.0/24)"
    } else if o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
    {
        "RFC 1918 (Private-Use)"
    } else {
        "Provider Metadata Documentation"
    }
}

// ==========================================
// Безопасные маски CIDR (фикс UB: >> 32 / >> 128)
// ==========================================

/// Маска хостовой части IPv4. Для `prefix == 0` возвращает `u32::MAX`, для `>= 32` — `0`.
#[inline]
pub fn ipv4_host_mask(prefix: u8) -> u32 {
    match prefix {
        0 => u32::MAX,
        32.. => 0,
        _ => u32::MAX >> prefix,
    }
}

/// Маска хостовой части IPv6. Для `prefix == 0` возвращает `u128::MAX`, для `>= 128` — `0`.
#[inline]
pub fn ipv6_host_mask(prefix: u8) -> u128 {
    match prefix {
        0 => u128::MAX,
        128.. => 0,
        _ => u128::MAX >> prefix,
    }
}

// ==========================================
// Парсинг обфусцированного IPv4
// ==========================================

/// Парсит альтернативные форматы IPv4:
/// - Decimal / Hex 32-bit: `2130706433`, `0x7f000001`
/// - Octal / Hex октеты: `0177.0.0.1`, `0x7f.0.0.1`
/// - Сокращённые формы (POSIX inet_aton): `127.1`, `169.254.43518`
///
/// Возвращает `None`, если строка — обычный dotted-decimal IPv4 без обфускации
/// (его уже проверил `check_ssrf_risk`).
pub fn parse_obfuscated_ipv4(host: &str) -> Option<Ipv4Addr> {
    let lower = host.to_ascii_lowercase();

    // IPv6 и zone-id (`%eth0` / `%25eth0`) — не IPv4-обфускация.
    // Хост с такими символами обрабатывается IPv6-веткой check_ssrf_risk.
    if lower.contains(':') || lower.contains('%') || lower.contains('[') || lower.contains(']') {
        return None;
    }

    let parse_part = |s: &str| -> Option<(u32, bool)> {
        if let Some(hex) = s.strip_prefix("0x") {
            if hex.is_empty() {
                return None;
            }
            u32::from_str_radix(hex, 16).ok().map(|v| (v, true))
        } else if s.len() > 1 && s.starts_with('0') && s.chars().all(|c| ('0'..='7').contains(&c)) {
            // Строгий POSIX octal: ведущий 0 + только 0..7.
            // "08" сюда НЕ попадёт (уйдёт в decimal — как glibc).
            u32::from_str_radix(s, 8).ok().map(|v| (v, true))
        } else if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
            s.parse::<u32>().ok().map(|v| (v, false))
        } else {
            None
        }
    };

    // 1. Одиночное 32-битное число: 2852039166 или 0xa9fea9fe
    if !lower.contains('.') {
        let (num, _) = parse_part(&lower)?;
        return Some(Ipv4Addr::from(num));
    }

    let parts: Vec<&str> = lower.split('.').collect();

    // 2. Сокращённые формы из 2 или 3 частей
    if parts.len() == 2 {
        let (a, _) = parse_part(parts[0])?;
        let (b, _) = parse_part(parts[1])?;
        if a <= 0xFF && b <= 0x00FF_FFFF {
            return Some(Ipv4Addr::from((a << 24) | b));
        }
        return None;
    }

    if parts.len() == 3 {
        let (a, _) = parse_part(parts[0])?;
        let (b, _) = parse_part(parts[1])?;
        let (c, _) = parse_part(parts[2])?;
        if a <= 0xFF && b <= 0xFF && c <= 0xFFFF {
            return Some(Ipv4Addr::from((a << 24) | (b << 16) | c));
        }
        return None;
    }

    // 3. 4 октета — только если есть обфускация (иначе это обычный IPv4)
    if parts.len() == 4 {
        let mut has_obfuscation = false;
        let mut octets = [0u8; 4];
        for (i, part) in parts.iter().enumerate() {
            let (val, is_obf) = parse_part(part)?;
            if val > 255 {
                return None;
            }
            if is_obf {
                has_obfuscation = true;
            }
            octets[i] = val as u8;
        }
        if has_obfuscation {
            return Some(Ipv4Addr::from(octets));
        }
    }

    None
}

// ==========================================
// Поиск вшитых IP в доменных именах
// ==========================================

/// Ищет вшитый IPv4 / IPv6 внутри домена (nip.io, sslip.io, traefik.me и white-label).
///
/// Фиксы:
/// - 8-hex поддомен принимается, только если декодированный IP — приватный/спец
///   (иначе `deadbeef.example.com` → ложное срабатывание на публичный IP).
/// - IPv6 через дефисы требует `--` или hex-буквы, иначе
///   `a-b-c-d-e-f-g-h.example.com` ложно парсится как IPv6.
pub fn extract_embedded_ssrf_ip(host_lower: &str) -> Option<(String, &'static str)> {
    let provider = if host_lower == "nip.io" || host_lower.ends_with(".nip.io") {
        "nip.io Wildcard DNS"
    } else if host_lower == "sslip.io" || host_lower.ends_with(".sslip.io") {
        "sslip.io Wildcard DNS"
    } else if host_lower == "traefik.me" || host_lower.ends_with(".traefik.me") {
        "traefik.me Wildcard DNS"
    } else if host_lower == "localtest.me" || host_lower.ends_with(".localtest.me") {
        "localtest.me Loopback DNS"
    } else if host_lower == "lvh.me" || host_lower.ends_with(".lvh.me") {
        "lvh.me Loopback DNS"
    } else if host_lower == "1u.ms" || host_lower.ends_with(".1u.ms") {
        "1u.ms DNS Rebinding / Loopback"
    } else if host_lower == "rbndr.us" || host_lower.ends_with(".rbndr.us") {
        "rbndr.us DNS Rebinding"
    } else if host_lower == "rebind.network" || host_lower.ends_with(".rebind.network") {
        "rebind.network DNS Rebinding"
    } else {
        "Custom / White-Label Wildcard DNS (nip.io / sslip.io compatible)"
    };

    // 1u.ms: make-127.0.0.1-rr.1u.ms и make-127-0-0-1-rr.1u.ms
    if let Some(prefix) = host_lower.strip_suffix(".1u.ms") {
        let candidate = prefix
            .strip_prefix("make-")
            .and_then(|s| s.strip_suffix("-rr"))
            .unwrap_or(prefix);
        if candidate.parse::<Ipv4Addr>().is_ok() {
            return Some((candidate.to_string(), provider));
        }
        let dashed = candidate.replace('-', ".");
        if dashed.parse::<Ipv4Addr>().is_ok() {
            return Some((dashed, provider));
        }
    }

    // Домены, резолвящиеся в 127.0.0.1 по умолчанию, без цифр в поддомене
    if (host_lower == "localtest.me"
        || host_lower.ends_with(".localtest.me")
        || host_lower == "lvh.me"
        || host_lower.ends_with(".lvh.me")
        || host_lower.ends_with(".traefik.me"))
        && !host_lower.chars().any(|c| c.is_ascii_digit())
    {
        return Some(("127.0.0.1".to_string(), provider));
    }

    let labels: Vec<&str> = host_lower.split('.').collect();
    if labels.len() < 3 {
        return None;
    }

    // 1. Поддомен из 4 числовых октетов через точку: 169.254.169.254.nip.io
    if labels.len() >= 6 {
        for window in labels[..labels.len() - 2].windows(4) {
            let candidate = window.join(".");
            if candidate.parse::<Ipv4Addr>().is_ok() {
                return Some((candidate, provider));
            }
        }
    }

    for &label in &labels[..labels.len() - 2] {
        // 2. Октеты через дефис: 169-254-169-254.nip.io
        let dash_parts: Vec<&str> = label.split('-').collect();
        if dash_parts.len() >= 4 {
            for window in dash_parts.windows(4) {
                if window
                    .iter()
                    .all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()))
                {
                    let candidate = window.join(".");
                    if candidate.parse::<Ipv4Addr>().is_ok() {
                        return Some((candidate, provider));
                    }
                }
            }
        }

        // 3. 8-значный Hex IPv4: 40B01609.nip.io (= 64.176.22.9)
        //    Фикс: принимаем только приватный/спец IP.
        if label.len() == 8 && label.chars().all(|c| c.is_ascii_hexdigit()) {
            if let Ok(num) = u32::from_str_radix(label, 16) {
                let ip = Ipv4Addr::from(num);
                if is_private_or_special_ipv4(ip) {
                    return Some((ip.to_string(), provider));
                }
            }
        }

        // 4. IPv6 через дефисы: 2001-db8--1.nip.io → 2001:db8::1
        //    Фикс: требуем `--` или hex-буквы a-f.
        if (label.contains("--") || label.matches('-').count() >= 2)
            && (label.contains("--")
                || label
                    .chars()
                    .any(|c| c.is_ascii_hexdigit() && !c.is_ascii_digit()))
        {
            let ipv6_candidate = label.replace('-', ":");
            if ipv6_candidate.parse::<Ipv6Addr>().is_ok() {
                return Some((ipv6_candidate, provider));
            }
        }
    }

    None
}

/// Приватный/спец IPv4: RFC1918, loopback, link-local, CGNAT, multicast,
/// broadcast, IMDS. Используется для фильтрации ложных срабатываний
/// 8-hex поддоменов.
fn is_private_or_special_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || o[0] == 0
        || o[0] >= 224
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || ip == Ipv4Addr::BROADCAST
        || CLOUD_METADATA_V4.iter().any(|(addr, _)| *addr == o)
}

// ==========================================
// Идентификация внутренних хостов
// ==========================================

/// Определяет точное назначение внутренних служебных и облачных хостов.
///
/// Возвращает `(описание, стандарт/источник)`.
pub fn identify_internal_hostname(host_lower: &str) -> Option<(&'static str, &'static str)> {
    match host_lower {
        "metadata.google.internal" | "metadata.google" => Some((
            "Google Cloud Platform (GCP) Metadata Server",
            "RFC 6761 / GCP IMDS (169.254.169.254)",
        )),
        "metadata" | "instance-data" => Some((
            "Cloud Instance Metadata Alias (AWS / OpenStack / Azure)",
            "Cloud IMDSv1 & IMDSv2",
        )),
        "metadata.azure.internal" => Some((
            "Microsoft Azure Instance Metadata Service",
            "Azure IMDS (169.254.169.254)",
        )),
        // Фикс: было "://tencentyun.com" — с scheme никогда не сматчится.
        "metadata.tencentyun.com" | "tencentyun.com" => Some((
            "Tencent Cloud Metadata Service",
            "Tencent Cloud IMDS (169.254.0.23)",
        )),
        "host.docker.internal" | "gateway.docker.internal" | "vm.docker.internal" => Some((
            "Docker Desktop / Engine Host Gateway",
            "Docker Internal DNS (access to host machine)",
        )),
        "host.containers.internal" => Some(("Podman Host Machine Gateway", "Podman Internal DNS")),
        "kubernetes.default"
        | "kubernetes.default.svc"
        | "kubernetes.default.svc.cluster.local" => Some((
            "Kubernetes Control Plane API Server",
            "Kubernetes Cluster DNS (ClusterIP)",
        )),
        _ => {
            if host_lower.ends_with(".svc.cluster.local")
                || host_lower.ends_with(".cluster.local")
                || host_lower == "svc"
                || host_lower.ends_with(".svc")
            {
                Some((
                    "Kubernetes Internal Cluster Service",
                    "Kubernetes DNS-Based Service Discovery",
                ))
            } else if host_lower == "home.arpa" || host_lower.ends_with(".home.arpa") {
                Some((
                    "Home Network Internal Hostname (.home.arpa)",
                    "RFC 8375 (Special-Use Domain home.arpa)",
                ))
            } else if host_lower.ends_with(".internal") {
                Some((
                    "Internal Cloud / Private Network Hostname (.internal)",
                    "ICANN / Cloud Private DNS",
                ))
            } else if host_lower.ends_with(".localhost") {
                Some((
                    "Reserved Local Loopback Subdomain (.localhost)",
                    "RFC 6761 §6.3 (Special-Use Domain Names)",
                ))
            } else if host_lower.ends_with(".local") {
                Some((
                    "mDNS / ZeroConf Local Network Hostname (.local)",
                    "RFC 6762 (Multicast DNS)",
                ))
            } else {
                None
            }
        }
    }
}

// ==========================================
// Форматирование
// ==========================================

/// `1234567` → `"1 234 567"`.
pub fn format_with_spaces(n: u64) -> String {
    let s = n.to_string();
    let mut res = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            res.push(' ');
        }
        res.push(ch);
    }
    res
}

/// Форматирует MAC из «чистых» 12 hex-символов в `AA:BB:CC:DD:EE:FF` (uppercase).
///
/// Централизует дублировавшийся в 3 местах `format!`.
pub fn format_mac_colon(clean: &str) -> String {
    if clean.len() < 12 || !clean.is_ascii() {
        return clean.to_ascii_uppercase();
    }
    format!(
        "{}:{}:{}:{}:{}:{}",
        &clean[0..2],
        &clean[2..4],
        &clean[4..6],
        &clean[6..8],
        &clean[8..10],
        &clean[10..12]
    )
    .to_ascii_uppercase()
}

/// Форматирует Unix-время в миллисекундах в `YYYY-MM-DD HH:MM:SS.mmm UTC`.
///
/// Реализация — Howard Hinnant, `civil_from_days`:
/// <https://howardhinnant.github.io/date_algorithms.html#civil_from_days>
/// Год начинается с 1 марта — так февраль уходит в конец года,
/// и все месяцы имеют длину `(153*m + 2)/5`.
/// 400-летний цикл григорианского календаря = 146097 дней ровно.
pub fn format_unix_millis_utc(unix_ms: u64) -> String {
    let secs = (unix_ms / 1_000) as i64;
    let millis = unix_ms % 1_000;

    let days = secs.div_euclid(86_400);
    let rem_secs = secs.rem_euclid(86_400);

    let hour = rem_secs / 3_600;
    let min = (rem_secs % 3_600) / 60;
    let sec = rem_secs % 60;

    // 719_468 — дни от 0000-03-01 до 1970-01-01
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // day-of-era (0..146096)
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // year-of-era
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // day-of-year
    let mp = (5 * doy + 2) / 153; // «март-ориентированный» месяц
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} UTC",
        year, month, day, hour, min, sec, millis
    )
}

// ==========================================
// UUID: декодирование timestamps
// ==========================================

/// Декодирует timestamp из UUIDv1 / UUIDv6 (100ns-интервалы от 1582-10-15).
///
/// v1: time_low(32) | time_mid(16) | version(4) | time_high(12) — «перепутанный» порядок.
/// v6: time_high(32) | time_mid(16) | version(4) | time_low(12) — прямой порядок
/// (RFC 9562 §5.6).
pub fn decode_uuid_v1_v6_timestamp(lower: &str, version: char) -> Option<String> {
    let p1 = u64::from_str_radix(lower.get(0..8)?, 16).ok()?;
    let p2 = u64::from_str_radix(lower.get(9..13)?, 16).ok()?;
    let p3 = u64::from_str_radix(lower.get(15..18)?, 16).ok()?;

    let timestamp_100ns = if version == '1' {
        (p3 << 48) | (p2 << 32) | p1
    } else {
        (p1 << 28) | (p2 << 12) | p3
    };

    // 122192928000000000 = 100ns-интервалы между 1582-10-15 и 1970-01-01
    const GREGORIAN_OFFSET: u64 = 0x01B2_1DD2_1381_4000;
    if timestamp_100ns < GREGORIAN_OFFSET {
        return None;
    }

    let unix_ms = (timestamp_100ns - GREGORIAN_OFFSET) / 10_000;
    Some(format_unix_millis_utc(unix_ms))
}

/// Декодирует Unix-timestamp (мс) из UUIDv7 (первые 48 бит, RFC 9562 §5.7).
pub fn decode_uuid_v7_timestamp(lower: &str) -> Option<(u64, String)> {
    let high = u64::from_str_radix(lower.get(0..8)?, 16).ok()?;
    let low = u64::from_str_radix(lower.get(9..13)?, 16).ok()?;
    let unix_ms = (high << 16) | low;
    Some((unix_ms, format_unix_millis_utc(unix_ms)))
}

// ==========================================
// MAC: lookup вендора
// ==========================================

/// Lookup вендора по OUI. Возвращает `(vendor, is_laa)`.
/// `None` для multicast (I/G-бит = 1) — это не unicast-интерфейс.
pub fn lookup_mac_vendor(mac: &str) -> Option<(&'static str, bool)> {
    let clean = mac.replace([':', '-', '.'], "").to_ascii_lowercase();
    let oui_str = clean.get(0..6)?;
    let oui = u32::from_str_radix(oui_str, 16).ok()?;
    let first_byte = (oui >> 16) as u8;

    // I/G-бит: multicast — не вендорный unicast
    if (first_byte & 0b0000_0001) != 0 {
        return None;
    }

    // U/L-бит: 1 = locally administered / virtual / random MAC
    let is_laa = (first_byte & 0b0000_0010) != 0;

    let vendor = match oui {
        // Виртуализация
        0x000C29 | 0x005056 | 0x000569 | 0x001C14 => Some("VMware Virtual Machine"),
        0x080027 | 0x0A0027 => Some("Oracle VirtualBox"),
        0x525400 => Some("QEMU / KVM Hypervisor"),
        0x00155D => Some("Microsoft Hyper-V"),
        0x00163E => Some("Xen / Cloud Hypervisor"),
        0x0242AC => Some("Docker Container"),
        0x001C42 => Some("Parallels Desktop"),

        // Железо
        0x001B63 | 0x3C15C2 | 0xF01898 | 0xA483E7 | 0xACDE48 | 0x28CFE9 => Some("Apple"),
        0x001B21 | 0x3C970E | 0x8C8D28 | 0xA0369F | 0x6805CA | 0x001E67 => Some("Intel"),
        0xB827EB | 0xDCA632 | 0xE45F01 | 0x28CDC1 => Some("Raspberry Pi"),
        0x001422 | 0x001EC9 | 0xB8CA3A | 0xD4BE53 => Some("Dell"),
        0x0017A4 | 0x3C5282 | 0x9457A5 | 0xEC8EB5 => Some("Hewlett Packard Enterprise (HPE)"),
        0x002590 | 0x0CC47A | 0xAC1F6B => Some("Supermicro"),
        0x00000C | 0x001B54 | 0xF4CFE2 => Some("Cisco"),
        0x001018 | 0x000AF7 | 0xB49691 => Some("Broadcom"),
        0x00E04C | 0x52544C | 0x002191 => Some("Realtek"),
        0x00C04F => Some("3Com"),
        _ => None,
    };

    vendor.map(|v| (v, is_laa))
}

// ==========================================
// Юнит-тесты
// ==========================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_dont_panic() {
        assert_eq!(ipv4_host_mask(0), u32::MAX);
        assert_eq!(ipv4_host_mask(32), 0);
        assert_eq!(ipv4_host_mask(24), 0xFF);
        assert_eq!(ipv6_host_mask(0), u128::MAX);
        assert_eq!(ipv6_host_mask(128), 0);
        assert_eq!(ipv6_host_mask(120), 0xFF);
    }

    #[test]
    fn obfuscated_ipv4() {
        assert_eq!(
            parse_obfuscated_ipv4("2130706433"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_obfuscated_ipv4("0x7f000001"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_obfuscated_ipv4("0177.0.0.1"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_obfuscated_ipv4("127.1"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_obfuscated_ipv4("169.254.43518"),
            Some(Ipv4Addr::new(169, 254, 169, 254))
        );
        // Смешанные формы: hex + decimal, octal в разных октетах
        assert_eq!(
            parse_obfuscated_ipv4("0x7f.0.0.1"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_obfuscated_ipv4("0177.0x0.0.01"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(parse_obfuscated_ipv4("8.8.8.8"), None);
        // IPv6 и zone-id не должны трактоваться как IPv4
        assert_eq!(parse_obfuscated_ipv4("fe80::1%eth0"), None);
        assert_eq!(parse_obfuscated_ipv4("fe80::1%25eth0"), None);
        assert_eq!(parse_obfuscated_ipv4("[::ffff:127.0.0.1]"), None);
    }

    #[test]
    fn embedded_ip_in_wildcard_dns() {
        assert_eq!(
            extract_embedded_ssrf_ip("169.254.169.254.nip.io").map(|x| x.0),
            Some("169.254.169.254".to_string())
        );
        assert_eq!(
            extract_embedded_ssrf_ip("169-254-169-254.nip.io").map(|x| x.0),
            Some("169.254.169.254".to_string())
        );
        // 8-hex приватного IP: 7f000001 = 127.0.0.1
        assert_eq!(
            extract_embedded_ssrf_ip("7f000001.nip.io").map(|x| x.0),
            Some("127.0.0.1".to_string())
        );
        // 8-hex публичного IP (deadbeef) НЕ должен срабатывать
        assert!(extract_embedded_ssrf_ip("deadbeef.nip.io").is_none());
        // 8 дефисов без hex-букв — не IPv6
        assert!(extract_embedded_ssrf_ip("a-b-c-d-e-f-g-h.example.com").is_none());
    }

    #[test]
    fn internal_hostnames() {
        assert!(identify_internal_hostname("metadata.google.internal").is_some());
        assert!(identify_internal_hostname("host.docker.internal").is_some());
        assert!(identify_internal_hostname("kubernetes.default.svc.cluster.local").is_some());
        assert!(identify_internal_hostname("foo.svc.cluster.local").is_some());
        assert!(identify_internal_hostname("printer.local").is_some());
        assert!(identify_internal_hostname("example.com").is_none());
    }

    #[test]
    fn time_format() {
        assert_eq!(format_unix_millis_utc(0), "1970-01-01 00:00:00.000 UTC");
        // 2024-01-01 00:00:00 UTC
        assert_eq!(
            format_unix_millis_utc(1_704_067_200_000),
            "2024-01-01 00:00:00.000 UTC"
        );
    }

    #[test]
    fn uuid_v7_timestamp() {
        // Пример UUIDv7 с известным timestamp
        let (ms, _) = decode_uuid_v7_timestamp("018f6e2c-1a2b-7c3d-8e4f-5a6b7c8d9e0f").unwrap();
        assert!(ms > 0);
    }

    #[test]
    fn mac_vendor_lookup() {
        assert_eq!(
            lookup_mac_vendor("00:0C:29:AA:BB:CC").map(|x| x.0),
            Some("VMware Virtual Machine")
        );
        assert_eq!(
            lookup_mac_vendor("B8:27:EB:AA:BB:CC").map(|x| x.0),
            Some("Raspberry Pi")
        );
        // Multicast (I/G = 1) → None
        assert!(lookup_mac_vendor("01:00:5E:00:00:01").is_none());
    }

    #[test]
    fn mac_format() {
        assert_eq!(format_mac_colon("000c29aabbcc"), "00:0C:29:AA:BB:CC");
    }
}
