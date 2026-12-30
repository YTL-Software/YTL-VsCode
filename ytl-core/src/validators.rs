use crate::check_common;
use crate::locales::Locale;
use regex::Regex;
use std::sync::OnceLock;
use uuid::Uuid;

pub struct ParsedUrl<'a> {
    pub scheme: &'a str,
    pub userinfo: Option<&'a str>,
    pub host: &'a str,
    pub port: Option<&'a str>,
    pub path: &'a str,
    pub query: Option<&'a str>,
}

pub struct ValidationError {
    pub title: String,
    pub message: String,
    pub is_info: bool,
    pub rule: Option<&'static str>,
    pub security_category: Option<&'static str>,
}

impl ValidationError {
    pub fn new(title: &str, message: &str) -> Self {
        Self {
            title: title.to_string(),
            message: message.to_string(),
            is_info: false,
            rule: None,
            security_category: None,
        }
    }

    pub fn info(title: &str, message: &str) -> Self {
        Self {
            title: title.to_string(),
            message: message.to_string(),
            is_info: true,
            rule: None,
            security_category: None,
        }
    }

    pub fn with_rule(mut self, rule: &'static str) -> Self {
        self.rule = Some(rule);
        self
    }

    pub fn with_category(mut self, category: &'static str) -> Self {
        self.security_category = Some(category);
        self
    }

    pub fn rule_id(&self) -> Option<&'static str> {
        self.rule
    }

    pub fn fmt(title: &str, title_args: &[&str], message: &str, msg_args: &[&str]) -> Self {
        Self {
            title: crate::utils::fmt_msg(title, title_args),
            message: crate::utils::fmt_msg(message, msg_args),
            is_info: false,
            rule: None,
            security_category: None,
        }
    }
}

/// Strict types accepted after the `>` operator together with a valid example.
/// Shared by the validator and the LSP completion provider so both stay in sync.
pub const STRICT_TYPES: &[(&str, &str)] = &[
    ("ipv4", "1.1.1.1"),
    ("ipv4.port", "1.1.1.1:1200"),
    ("ipv6", "2001:db8::1"),
    ("ipv6.port", "[2001:db8::1]:1200"),
    ("cidr", "192.168.1.0/24"),
    ("cidr.port", "192.168.1.0/24:1200"),
    ("mac", "00:11:22:33:44:55"),
    ("uuid", "550e8400-e29b-41d4-a716-446655440000"),
    ("port", "8080"),
    ("email", "user@example.com"),
    ("url", "https://example.com/path"),
    ("regex", "y'^[a-z]+$'"),
];

pub fn strict_type_description<'a>(name: &str, locale: &'a Locale) -> &'a str {
    match name {
        "ipv4" => &locale.strict_type_ipv4,
        "ipv4.port" => &locale.strict_type_ipv4_port,
        "ipv6" => &locale.strict_type_ipv6,
        "ipv6.port" => &locale.strict_type_ipv6_port,
        "cidr" => &locale.strict_type_cidr,
        "cidr.port" => &locale.strict_type_cidr_port,
        "mac" => &locale.strict_type_mac,
        "uuid" => &locale.strict_type_uuid,
        "port" => &locale.strict_type_port,
        "email" => &locale.strict_type_email,
        "url" => &locale.strict_type_url,
        "regex" => &locale.strict_type_regex,
        _ => "",
    }
}

pub fn is_strict_type(name: &str) -> bool {
    STRICT_TYPES
        .iter()
        .any(|(type_name, _)| type_name.eq_ignore_ascii_case(name))
}

/// Validates a numeric range literal `min~max` and enforces `min <= max`.
/// Returns `None` when the text is not a numeric range.
pub fn validate_range_bounds(text: &str, locale: &Locale) -> Option<ValidationError> {
    let (left, right) = text.trim().split_once('~')?;
    let (left, right) = (left.trim(), right.trim());
    let (min, max) = (left.parse::<f64>().ok()?, right.parse::<f64>().ok()?);

    (min > max).then(|| {
        ValidationError::fmt(
            &locale.range_invalid_bounds,
            &[],
            &locale.range_invalid_bounds_msg,
            &[left, right, left, right],
        )
    })
}

// === IPv4 ===
pub fn validate_ipv4(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    let text = check_common!(
        text,
        locale,
        ipv4_quotes_forbidden,
        ipv4_quotes_forbidden_msg,
        ipv4_spaces_forbidden,
        ipv4_spaces_forbidden_msg
    );

    if text.contains("://") {
        return Err(ValidationError::new(
            &locale.ipv4_url_forbidden,
            &locale.ipv4_url_forbidden_msg,
        ));
    }

    if text.contains(':') {
        return Err(ValidationError::new(
            &locale.ipv4_port_forbidden,
            &locale.ipv4_port_forbidden_msg,
        ));
    }

    if text.contains('/') {
        return Err(ValidationError::new(
            &locale.ipv4_cidr_forbidden,
            &locale.ipv4_cidr_forbidden_msg,
        ));
    }

    let parts: Vec<&str> = text.split('.').collect();

    let is_obsolete_ip = (parts.len() == 1 && text.parse::<u32>().is_ok_and(|n| n > 999))
        || parts.iter().any(|p| {
            p.strip_prefix("0x")
                .or_else(|| p.strip_prefix("0X"))
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit()))
        });

    if is_obsolete_ip {
        return Err(ValidationError::new(
            &locale.ipv4_hex_forbidden,
            &locale.ipv4_hex_forbidden_msg,
        ));
    }

    if parts.len() == 1
        && !text.is_empty()
        && text.chars().any(|c| c.is_alphabetic())
        && !(text.len() <= 3 && text.chars().all(|c| c.is_ascii_digit()))
        && text
            .chars()
            .all(|c| c.is_alphabetic() || c.is_ascii_digit() || c == '-')
    {
        return Err(ValidationError::new(
            &locale.ipv4_not_an_ip,
            &locale.ipv4_not_an_ip_msg,
        ));
    }

    if text.starts_with('.') || text.ends_with('.') {
        return Err(ValidationError::new(
            &locale.ipv4_start_end_dot,
            &locale.ipv4_start_end_dot_msg,
        ));
    }

    if let Some(i) = parts.iter().position(|p| p.is_empty()) {
        return Err(ValidationError::fmt(
            &locale.ipv4_empty_octet,
            &[],
            &locale.ipv4_empty_octet_msg,
            &[&(i + 1).to_string()],
        ));
    }

    if parts.len() == 1 {
        crate::utils::check_bad_chars_grid(
            text,
            "IPv4",
            &locale.hint_digits,

            |c| c.is_ascii_digit(),
            locale,
        )?;
    } else {
        crate::utils::check_parts_bad_chars_grid(
            &parts,
            "IPv4",
            &locale.ipv4_octet_name,
            &locale.hint_digits,

            |_| false,
            |c| c.is_ascii_digit(),
            locale,
        )?;
    }

    // 2. ТЕПЕРЬ, когда мы уверены, что везде только чистые цифры, проверяем количество октетов
    if parts.len() != 4 {
        return Err(ValidationError::fmt(
            &locale.ipv4_invalid_format,
            &[],
            &locale.ipv4_expected_octets,
            &[&parts.len().to_string()],
        ));
    }

    // 3. Проверяем длину октетов, ведущие нули и диапазон 0..=255
    let mut out_of_range = Vec::new();
    let mut leading_zeros = Vec::new();

    for (i, &part) in parts.iter().enumerate() {
        let len = part.len();
        if len > 1 && part.starts_with('0') {
            leading_zeros.push((i + 1, part));
        }

        if len > 3 || part.parse::<u8>().is_err() {
            out_of_range.push((i + 1, part));
        }
    }

    if !leading_zeros.is_empty() {
        return Err(if leading_zeros.len() == 4 {
            ValidationError::new(
                &locale.ipv4_leading_zero,
                &locale.ipv4_all_leading_zeros_msg,
            )
        } else if leading_zeros.len() == 1 {
            ValidationError::fmt(
                &locale.ipv4_leading_zero,
                &[],
                &locale.ipv4_leading_zero_msg,
                &[&leading_zeros[0].0.to_string()],
            )
        } else {
            let indices = leading_zeros
                .iter()
                .map(|(i, _)| i.to_string())
                .collect::<Vec<_>>()
                .join(", ");

            ValidationError::fmt(
                &locale.ipv4_leading_zero,
                &[],
                &locale.ipv4_leading_zeros_msg,
                &[&indices],
            )
        });
    }

    if !out_of_range.is_empty() {
        return Err(if out_of_range.len() == 4 {
            ValidationError::new(
                &locale.ipv4_out_of_range,
                &locale.ipv4_all_out_of_range_msg,
            )
        } else if out_of_range.len() == 1 {
            ValidationError::fmt(
                &locale.ipv4_out_of_range,
                &[],
                &locale.ipv4_out_of_range_msg,
                &[&out_of_range[0].0.to_string()],
            )
        } else {
            let indices = out_of_range
                .iter()
                .map(|(i, _)| i.to_string())
                .collect::<Vec<_>>()
                .join(", ");

            ValidationError::fmt(
                &locale.ipv4_out_of_range,
                &[],
                &locale.ipv4_out_of_ranges_msg,
                &[&indices],
            )
        });
    }
    Ok(())
}

// === IPv6 ===
pub fn validate_ipv6(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    // 1. Убираем BOM
    let text = text.trim_start_matches('\u{FEFF}');

    // 2. Проверка на IPv4-строку (точки без двоеточий)
    if text.contains('.') && !text.contains(':') {
        crate::utils::check_bad_chars_grid(
            text,
            "IPv6",
            &locale.hint_hex,
            |c| c.is_ascii_digit() || c == '.',
            locale,
        )?;
        let suggested = validate_ipv4(text, locale)
            .map(|()| format!("::ffff:{}", text))
            .unwrap_or_else(|_| "::1".to_string());
        return Err(ValidationError::fmt(
            &locale.ipv6_ipv4_instead,
            &[],
            &locale.ipv6_ipv4_instead_msg,
            &[&suggested],
        ));
    }

    // 3. Отрезаем зону действия (%eth0) для IPv6
    let (text, zone) = text
        .split_once('%')
        .map_or((text, None), |(ip, z)| (ip, Some(z)));

    // 4. Стандартные проверки (скобки ДО пробелов!)
    if text.contains(['"', '\'']) {
        return Err(ValidationError::new(
            &locale.ipv6_quotes_forbidden,
            &locale.ipv6_quotes_forbidden_msg,
        ));
    }

    if text.contains(['[', ']']) {
        return Err(ValidationError::new(
            &locale.ipv6_brackets,
            &locale.ipv6_brackets_msg,
        ));
    }

    if text.chars().any(char::is_whitespace) {
        return Err(ValidationError::new(
            &locale.ipv6_whitespace,
            &locale.ipv6_whitespace_msg,
        ));
    }

    if text.contains('/') {
        return Err(ValidationError::new(
            &locale.ipv6_cidr_forbidden,
            &locale.ipv6_cidr_forbidden_msg,
        ));
    }

    // 5. Поддельные разделители: Unicode-двоеточия и точки (сеткой по 2 колонки)
    crate::utils::check_fake_separators(
        text,
        &['∶', '꞉', '：', '﹕', '．', '․', '。'],
        &locale.ipv6_bad_dot,
        &locale.ipv6_bad_dot_msg,
    )?;

    // 7. Проверка на тройные и множественные двоеточия
    if text.contains(":::") {
        return Err(ValidationError::new(
            &locale.ipv6_triple_colons,
            &locale.ipv6_triple_colons_msg,
        ));
    }

    if text.matches("::").count() > 1 {
        return Err(ValidationError::new(
            &locale.ipv6_multiple_colons,
            &locale.ipv6_multiple_colons_msg,
        ));
    }

    let has_double_colon = text.contains("::");

    if text.starts_with(':') && (!has_double_colon || !text.starts_with("::")) {
        return Err(ValidationError::new(
            &locale.ipv6_empty_first_group,
            &locale.ipv6_empty_first_group_msg,
        ));
    }

    if text.ends_with(':') && (!has_double_colon || !text.ends_with("::")) {
        return Err(ValidationError::new(
            &locale.ipv6_empty_last_group,
            &locale.ipv6_empty_last_group_msg,
        ));
    }

    // Если нет ни одного ':' и есть символы вне hex (например, localhost)
    if !text.contains(':') && text.chars().any(|c| !c.is_ascii_hexdigit()) {
        return Err(ValidationError::new(
            &locale.ipv6_not_an_ip,
            &locale.ipv6_not_an_ip_msg,
        ));
    }

    let mut parts: Vec<&str> = text.split(':').collect();
    if has_double_colon {
        parts.retain(|s| !s.is_empty());
    }

    let is_embedded_ipv4 = text.contains('.');
    let expected = if is_embedded_ipv4 { 7 } else { 8 };
    let actual = parts.len();

    use std::cmp::Ordering::{Equal, Greater, Less};
    match (has_double_colon, actual.cmp(&expected)) {
        (false, Less) => {
            return Err(ValidationError::fmt(
                &locale.ipv6_missing_group,
                &[],
                &locale.ipv6_missing_group_msg,
                &[&expected.to_string(), &actual.to_string()],
            ));
        }
        (false, Greater) => {
            return Err(ValidationError::fmt(
                &locale.ipv6_too_many_groups_no_compress,
                &[],
                &locale.ipv6_too_many_groups_no_compress_msg,
                &[&expected.to_string(), &actual.to_string()],
            ));
        }
        (true, Equal | Greater) => {
            return Err(ValidationError::fmt(
                &locale.ipv6_too_many_groups,
                &[],
                &locale.ipv6_too_many_groups_msg,
                &[&actual.to_string()],
            ));
        }
        _ => {}
    }

    // 8. Проверка вложенного IPv4 (по RFC 4291 он разрешен ТОЛЬКО в самом конце адреса)
    if is_embedded_ipv4 {
        if text.ends_with("::") || !parts.last().is_some_and(|last| last.contains('.')) {
            return Err(ValidationError::new(
                &locale.ipv6_embedded_ipv4_position,
                &locale.ipv6_embedded_ipv4_position_msg,
            ));
        }

        if let Some(&ipv4_part) = parts.last() {
            if let Err(e) = validate_ipv4(ipv4_part, locale) {
                let inner_err = format!("\n{}\n{}", e.title, e.message);
                return Err(ValidationError::fmt(
                    &locale.ipv6_invalid_embedded_ipv4,
                    &[],
                    &locale.ipv6_invalid_embedded_ipv4_msg,
                    &[&inner_err],
                ));
            }
        }
    }

    // 9. СНАЧАЛА собираем ВСЕ недопустимые символы в группах (включая кириллицу и Unicode)
    crate::utils::check_parts_bad_chars_grid(
        &parts,
        "IPv6",
        &locale.ipv6_group_name,
        &locale.hint_hex,
        |g| g.is_empty() || g.contains('.'),
        |c| c.is_ascii_hexdigit(),
        locale,
    )?;

    // 10. ТЕПЕРЬ проверяем длину каждой группы (не более 4 hex-цифр)
    let too_long: Vec<usize> = parts
        .iter()
        .enumerate()
        .filter(|(_, g)| !g.is_empty() && !g.contains('.') && g.len() > 4)
        .map(|(i, _)| i + 1)
        .collect();

    if !too_long.is_empty() {
        return Err(if too_long.len() == 8 {
            ValidationError::new(
                &locale.ipv6_group_too_long,
                &locale.ipv6_all_groups_too_long_msg,
            )
        } else if too_long.len() == 1 {
            ValidationError::fmt(
                &locale.ipv6_group_too_long,
                &[],
                &locale.ipv6_group_too_long_msg,
                &[&too_long[0].to_string()],
            )
        } else {
            let indices = too_long
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(", ");

            ValidationError::fmt(
                &locale.ipv6_group_too_long,
                &[],
                &locale.ipv6_groups_too_long_msg,
                &[&indices],
            )
        });
    }

    if let Some(zone) = zone {
        if zone.is_empty() {
            return Err(ValidationError::new(
                &locale.ipv6_zone_empty,
                &locale.ipv6_zone_empty_msg,
            ));
        }
        crate::utils::check_bad_chars_grid(
            zone,
            "IPv6",
            &locale.hint_ascii,
            |c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~'),
            locale,
        )?;
        if text
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|a| !a.is_unicast_link_local() && !a.is_multicast())
        {
            return Err(ValidationError::new(
                &locale.ipv6_zone_forbidden_global,
                &locale.ipv6_zone_forbidden_global_msg,
            ));
        }
    }
    Ok(())
}

// === UUID ===
pub fn validate_uuid(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    let text = check_common!(
        text,
        locale,
        uuid_quotes_forbidden,
        uuid_quotes_forbidden_msg,
        uuid_whitespace,
        uuid_whitespace_msg
    );

    if text
        .get(..4)
        .is_some_and(|s| s.eq_ignore_ascii_case("urn:"))
    {
        return Err(ValidationError::new(
            &locale.uuid_urn,
            &locale.uuid_urn_msg,
        ));
    }

    if text.starts_with('{') || text.ends_with('}') {
        return Err(ValidationError::new(
            &locale.uuid_braces,
            &locale.uuid_braces_msg,
        ));
    }

    // Проверка на Unicode-тире и неразрывные дефисы (–, —, ‑, −)
    crate::utils::check_fake_separators(
        text,
        &['–', '—', '‑', '−', '﹣', '－'],
        &locale.uuid_bad_hyphen,
        &locale.uuid_bad_hyphen_msg,
    )?;

    // Если нет дефисов и есть не-hex буквы (например, localhost или null)
    if !text.contains('-')
        && text
            .chars()
            .any(|c| c.is_alphabetic() && !c.is_ascii_hexdigit())
    {
        return Err(ValidationError::new(
            &locale.uuid_not_a_uuid,
            &locale.uuid_not_a_uuid_msg,
        ));
    }

    // Слитный UUID из 32 hex-символов без дефисов
    if text.len() == 32 && text.chars().all(|c| c.is_ascii_hexdigit()) {
        let formatted = format!(
            "{}-{}-{}-{}-{}",
            &text[0..8],
            &text[8..12],
            &text[12..16],
            &text[16..20],
            &text[20..32]
        );
        return Err(ValidationError::fmt(
            &locale.uuid_unhyphenated,
            &[],
            &locale.uuid_unhyphenated_msg,
            &[&formatted],
        ));
    }

    let char_count = text.chars().count();
    if char_count != 36 {
        return Err(ValidationError::fmt(
            &locale.uuid_invalid_length,
            &[],
            &locale.uuid_invalid_length_msg,
            &[&char_count.to_string()],
        ));
    }

    // Если вместо '-' использованы '_' или ':'
    if text.contains(['_', ':']) && !text.contains('-') {
        return Err(ValidationError::new(
            &locale.uuid_wrong_separator,
            &locale.uuid_wrong_separator_msg,
        ));
    }

    // Проверяем недопустимые символы (кроме '-') ДО проверки позиций дефисов
    let hex_part = text.replace('-', "");
    crate::utils::check_bad_chars_grid(
        &hex_part,
        "UUID",
        &locale.hint_hex,

        |c| c.is_ascii_hexdigit(),
        locale,
    )?;

    let hyphens = text.matches('-').count();
    if hyphens != 4 {
        return Err(ValidationError::fmt(
            &locale.uuid_missing_hyphens,
            &[],
            &locale.uuid_missing_hyphens_msg,
            &[&hyphens.to_string()],
        ));
    }

    let b = text.as_bytes();
    if [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') {
        return Err(ValidationError::new(
            &locale.uuid_invalid_format,
            &locale.uuid_invalid_format_msg,
        ));
    }

    Uuid::parse_str(text).map(|_| ()).map_err(|_| {
        ValidationError::new(&locale.uuid_invalid_format, &locale.uuid_invalid_format_msg)
    })
}

// === CIDR ===
pub fn validate_cidr(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    let text = check_common!(
        text,
        locale,
        cidr_quotes_forbidden,
        cidr_quotes_forbidden_msg,
        cidr_whitespace,
        cidr_whitespace_msg
    );

    if text.contains('\\') {
        return Err(ValidationError::new(
            &locale.cidr_backslash,
            &locale.cidr_backslash_msg,
        ));
    }

    // Поддельные Unicode-слэши (сеткой по 2 колонки)
    crate::utils::check_fake_separators(
        text,
        &['∕', '／', '⁄'],
        &locale.cidr_bad_char,
        &locale.cidr_bad_char_msg,
    )?;

    if !text.contains('/') {
        // Если нет ни '.', ни ':', и есть буквы (например, localhost или any)
        if !text.contains(['.', ':']) && text.chars().any(char::is_alphabetic) {
            return Err(ValidationError::new(
                &locale.cidr_not_a_cidr,
                &locale.cidr_not_a_cidr_msg,
            ));
        }

        // 2. IPv4 с портом (192.168.1.1:8080)
        if text
            .split_once(':')
            .is_some_and(|(l, _)| l.parse::<std::net::Ipv4Addr>().is_ok())
        {
            return Err(ValidationError::new(
                &locale.cidr_port_forbidden,
                &locale.cidr_port_forbidden_msg,
            ));
        }

        return Err(ValidationError::new(
            &locale.cidr_missing_prefix,
            &locale.cidr_missing_prefix_msg,
        ));
    }

    let parts: Vec<&str> = text.split('/').collect();
    if parts.len() != 2 {
        return Err(ValidationError::new(
            &locale.cidr_too_many_slashes,
            &locale.cidr_too_many_slashes_msg,
        ));
    }

    let (ip_part, prefix_part) = (parts[0], parts[1]);

    if ip_part.is_empty() {
        return Err(ValidationError::new(
            &locale.cidr_empty_ip,
            &locale.cidr_empty_ip_msg,
        ));
    }

    // Проверка зоны (%eth0) с валидацией очищенного IP и префикса
    if ip_part.contains('%') {
        return Err(ValidationError::new(
            &locale.cidr_zone_forbidden,
            &locale.cidr_zone_forbidden_msg,
        ));
    }

    // Сохраняем валидный '/префикс' для подсказок при ошибке внутри IP-части
    // ВСТАВЛЯЕМ ЭТО:
    let is_v6 = ip_part.contains(':');

    if is_v6 {
        validate_ipv6(ip_part, locale)?;
    } else {
        if ip_part.contains("..") {
            return Err(ValidationError::new(
                &locale.cidr_double_dot,
                &locale.cidr_double_dot_msg,
            ));
        }
        validate_ipv4(ip_part, locale)?;
    }

    if prefix_part.is_empty() {
        return Err(ValidationError::new(
            &locale.cidr_empty_prefix,
            &locale.cidr_empty_prefix_msg,
        ));
    }

    // Маска подсети вместо префикса (например, 192.168.1.0/255.255.255.128 -> 192.168.1.0/25)
    if prefix_part.contains('.') {
        return Err(ValidationError::new(
            &locale.cidr_subnet_mask,
            &locale.cidr_subnet_mask_msg,
        ));
    }

    crate::utils::check_bad_chars_grid(
        prefix_part,
        "CIDR",
        &locale.hint_digits,
        |c| c.is_ascii_digit(),
        locale,
    )?;

    if prefix_part.len() > 1 && prefix_part.starts_with('0') {
        return Err(ValidationError::new(
            &locale.cidr_leading_zero,
            &locale.cidr_leading_zero_msg,
        ));
    }

    let (max_pref, out_title, out_msg) = if is_v6 {
        (
            128,
            &locale.cidr_prefix_out_of_range_ipv6,
            &locale.cidr_prefix_out_of_range_ipv6_msg,
        )
    } else {
        (
            32,
            &locale.cidr_prefix_out_of_range_ipv4,
            &locale.cidr_prefix_out_of_range_ipv4_msg,
        )
    };

    if !prefix_part.parse::<u32>().is_ok_and(|p| p <= max_pref) {
        return Err(ValidationError::new(out_title, out_msg));
    }
    Ok(())
}

// === PORT ===
pub fn validate_port(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    let text = check_common!(
        text,
        locale,
        port_quotes_forbidden,
        port_quotes_forbidden_msg,
        port_whitespace,
        port_whitespace_msg
    );

    crate::utils::check_bad_chars_grid(
        text,
        "Port",
        &locale.hint_port_digits,
        |c| c.is_ascii_digit(),
        locale,
    )?;

    if text.len() > 5 {
        return Err(ValidationError::fmt(
            &locale.port_out_of_range,
            &[],
            &locale.port_too_long_msg,
            &[&text.len().to_string()],
        ));
    }

    text.parse::<u16>().map(|_| ()).map_err(|_| {
        ValidationError::fmt(
            &locale.port_out_of_range,
            &[],
            &locale.port_out_of_range_msg,
            &[text],
        )
    })
}

// === Composite types with mandatory port ===
/// Split `[ipv6]:port` into the IPv6 literal inside brackets and the port.
pub fn split_ipv6_port_parts(text: &str) -> Option<(&str, &str)> {
    let inner_and_rest = text.strip_prefix('[')?;
    let (ip, after_bracket) = inner_and_rest.split_once(']')?;
    let port = after_bracket.strip_prefix(':')?;
    Some((ip, port))
}

/// Split `cidr:port` (including `[ipv6]/prefix:port` and `ipv6/prefix:port`)
/// into the normalized CIDR subnet and the port.
pub fn split_cidr_port_parts(text: &str) -> Option<(String, &str)> {
    let (cidr_raw, port) = if let Some(slash_idx) = text.find('/') {
        let rest = &text[slash_idx + 1..];
        let colon_rel = rest.find(':')?;
        (&text[..slash_idx + 1 + colon_rel], &rest[colon_rel + 1..])
    } else {
        let (left, right) = text.rsplit_once(':')?;
        (left, right)
    };

    let normalized = if cidr_raw.starts_with('[') {
        cidr_raw.find(']').map_or_else(
            || cidr_raw.to_string(),
            |close| {
                if cidr_raw[1..close].contains(':') {
                    format!("{}{}", &cidr_raw[1..close], &cidr_raw[close + 1..])
                } else {
                    cidr_raw.to_string()
                }
            },
        )
    } else {
        cidr_raw.to_string()
    };

    Some((normalized, port))
}

pub fn validate_ipv4_port(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    let Some((ip, port)) = text.split_once(':') else {
        return Err(ValidationError::new(
            &locale.ipv4_port_expected,
            &locale.ipv4_port_expected_msg,
        ));
    };

    validate_ipv4(ip, locale)?;

    if port.is_empty() {
        return Err(ValidationError::new(
            &locale.ipv4_port_empty,
            &locale.ipv4_port_empty_msg,
        ));
    }

    validate_port(port, locale)
}

pub fn validate_ipv6_port(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    let text = text.trim();

    if let Some((ip, port)) = split_ipv6_port_parts(text) {
        validate_ipv6(ip, locale)?;
        if port.chars().any(char::is_whitespace) {
            return Err(ValidationError::new(
                &locale.ipv6_whitespace,
                &locale.ipv6_whitespace_msg,
            ));
        }
        if port.is_empty() {
            return Err(ValidationError::new(
                &locale.ipv6_port_empty,
                &locale.ipv6_port_empty_msg,
            ));
        }
        return validate_port(port, locale);
    }

    if let Some(inner) = text.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if !inner.contains(']') {
            validate_ipv6(inner, locale)?;
            return Err(ValidationError::new(
                &locale.ipv6_port_empty,
                &locale.ipv6_port_empty_msg,
            ));
        }
    }

    if let Some(after) = text
        .strip_prefix('[')
        .and_then(|s| s.split_once(']').map(|(_, rest)| rest))
    {
        if after.chars().any(char::is_whitespace) {
            return Err(ValidationError::new(
                &locale.ipv6_whitespace,
                &locale.ipv6_whitespace_msg,
            ));
        }
    }

    Err(ValidationError::new(
        &locale.ipv6_port_expected,
        &locale.ipv6_port_expected_msg,
    ))

}

pub fn validate_cidr_port(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    let Some((cidr, port)) = split_cidr_port_parts(text) else {
        let normalized = text.trim();
        if validate_cidr(normalized, locale).is_ok() {
            return Err(ValidationError::new(
                &locale.cidr_port_empty,
                &locale.cidr_port_empty_msg,
            ));
        }
        return Err(ValidationError::new(
            &locale.cidr_port_expected,
            &locale.cidr_port_expected_msg,
        ));
    };

    validate_cidr(&cidr, locale)?;

    if port.is_empty() {
        return Err(ValidationError::new(
            &locale.cidr_port_empty,
            &locale.cidr_port_empty_msg,
        ));
    }

    validate_port(port, locale)
}

// === MAC ===
pub fn validate_mac(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    let text = check_common!(
        text,
        locale,
        mac_quotes_forbidden,
        mac_quotes_forbidden_msg,
        mac_whitespace,
        mac_whitespace_msg
    );

    if text.is_empty() {
        return Err(ValidationError::new(
            &locale.mac_empty,
            &locale.mac_empty_msg,
        ));
    }

    let clean_text = text.replace([':', '-', '.'], "");
    if clean_text.is_empty() {
        return Err(ValidationError::new(
            &locale.mac_only_separators,
            &locale.mac_only_separators_msg,
        ));
    }

    crate::utils::check_bad_chars_grid(
        &clean_text,
        "MAC",
        &locale.hint_hex,

        |c| c.is_ascii_hexdigit(),
        locale,
    )?;

    let (has_colon, has_dash, has_dot) =
        (text.contains(':'), text.contains('-'), text.contains('.'));
    let sep_count = has_colon as u8 + has_dash as u8 + has_dot as u8;

    if sep_count > 1 {
        return Err(ValidationError::new(
            &locale.mac_mixed_separators,
            &locale.mac_mixed_separators_msg,
        ));
    }

    let len = clean_text.len();

    let is_mac_with_typo = matches!(len, 12 | 16 | 20 | 40)
        && text
            .split(':')
            .filter(|s| !s.is_empty())
            .all(|g| g.len() == 2);

    if text.contains("::") && !is_mac_with_typo && validate_ipv6(text, locale).is_ok() {
        return Err(ValidationError::new(
            &locale.mac_ipv6_instead,
            &locale.mac_ipv6_instead_msg,
        ));
    }

    if ["::", "--", ".."].iter().any(|d| text.contains(d)) {
        return Err(ValidationError::new(
            &locale.mac_double_sep,
            &locale.mac_double_sep_msg,
        ));
    }

    if sep_count == 0 {
        return if matches!(len, 12 | 16) {
            Ok(())
        } else {
            Err(ValidationError::fmt(
                &locale.mac_invalid_length,
                &[],
                &locale.mac_unseparated_length_msg,
                &[&len.to_string()],
            ))
        };
    }

    let parts: Vec<&str> = text.split([':', '-', '.']).collect();
    if parts.first() == Some(&"") || parts.last() == Some(&"") {
        return Err(ValidationError::new(
            &locale.mac_invalid_grouping,
            &locale.mac_empty_group_msg,
        ));
    }

    if !matches!(len, 12 | 16 | 20 | 40) {
        return Err(ValidationError::fmt(
            &locale.mac_invalid_length,
            &[],
            &locale.mac_invalid_length_msg,
            &[&len.to_string()],
        ));
    }

    let group_size = if has_dot { 4 } else { 2 };
    if let Some(&bad_part) = parts.iter().find(|p| p.len() != group_size) {
        return Err(ValidationError::fmt(
            &locale.mac_invalid_group_len,
            &[],
            &locale.mac_invalid_group_len_msg,
            &[bad_part, &group_size.to_string()],
        ));
    }

    Ok(())
}

// === REGEX ===
pub fn validate_regex(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    // Проверка на висячий слэш y'\' или незакрытую кавычку y'...
    let has_trailing_backslash = if let Some(inner) = text.strip_prefix("y'") {
        if let Some(body) = inner.strip_suffix('\'') {
            body.chars().rev().take_while(|&c| c == '\\').count() % 2 == 1
        } else {
            true
        }
    } else {
        false
    };

    if has_trailing_backslash {
        return Err(ValidationError::new(
            &locale.regex_trailing_backslash,
            &locale.regex_trailing_backslash_msg,
        ));
    }

    // Убираем y' и ' (ровно по краям)
    let pattern = text
        .strip_prefix("y'")
        .and_then(|s| s.strip_suffix('\''))
        .unwrap_or_else(|| text.trim_start_matches("y'").trim_end_matches('\''));

    if pattern.trim().is_empty() {
        return Err(ValidationError::new(
            &locale.regex_empty,
            &locale.regex_empty_msg,
        ));
    }

    // 1. Проверка на не-ASCII символы
    crate::utils::check_bad_chars_grid(
        pattern,
        "Regex",
        &locale.hint_ascii,
        |c| c.is_ascii(),
        locale,
    )?;

    // 2. Проверка на лишнюю закрывающую скобку ']' вне [...]
    let (mut class_depth, mut escaped, mut i) = (0usize, false, 0usize);
    let bytes = pattern.as_bytes();

    while i < bytes.len() {
        if std::mem::take(&mut escaped) {
            i += 1;
            continue;
        }
        match bytes[i] {
            b'\\' => escaped = true,
            b'[' => {
                class_depth += 1;
                i += match bytes.get(i + 1..i + 3) {
                    Some([b'^', b']', ..]) => 2,
                    Some([b']', ..]) => 1,
                    _ => 0,
                };
            }
            b']' if class_depth > 0 => class_depth -= 1,
            b']' => {
                return Err(ValidationError::new(
                    &locale.regex_unopened_class,
                    &locale.regex_unopened_class_msg,
                ));
            }
            _ => {}
        }
        i += 1;
    }

    // Проверка 2.1: Квантификатор сразу после якоря (^*, ^+, ^?, ^{...}, $*, \b+, \A*, \z+ и т.д.)
    static QUANTIFIER_ON_ANCHOR: OnceLock<Regex> = OnceLock::new();
    let anchor_quant = QUANTIFIER_ON_ANCHOR.get_or_init(|| {
        Regex::new(r"(?:^|[^\\])(?:\^|\$|\\[bBAzZ])(?:[+*?]|\{\d+,?\d*\})").unwrap()
    });
    if anchor_quant.is_match(pattern) {
        return Err(ValidationError::new(
            &locale.regex_repetition,
            &locale.regex_repetition_msg,
        ));
    }

    // Проверка 2.2: Двойные квантификаторы подряд (a**, a++, a*+, a+*, a{2}{3}, a??*)
    static DOUBLE_QUANTIFIER: OnceLock<Regex> = OnceLock::new();
    let double_quant = DOUBLE_QUANTIFIER.get_or_init(|| {
        Regex::new(r"(?:[+*]|\{\d+,?\d*\})\s*(?:[+*]|\{\d+,?\d*\})|\?\?\s*[+*?]").unwrap()
    });
    if double_quant.is_match(pattern) {
        return Err(ValidationError::new(
            &locale.regex_repetition,
            &locale.regex_repetition_msg,
        ));
    }

    // Проверка на опечатки в POSIX-классах вида [[:...:]]
    if let Some(start) = pattern.find("[:") {
        // Проверяем, что перед [: стоит '[' (то есть это именно [[:...]], а не обычный класс [:abc])
        if start > 0 && pattern.as_bytes()[start - 1] == b'[' {
            let rest = &pattern[start + 2..];
            if let Some(end) = rest.find(":]") {
                let class_name = &rest[..end];
                let valid_posix = matches!(
                    class_name,
                    "alnum"
                        | "alpha"
                        | "ascii"
                        | "blank"
                        | "cntrl"
                        | "digit"
                        | "graph"
                        | "lower"
                        | "print"
                        | "punct"
                        | "space"
                        | "upper"
                        | "word"
                        | "xdigit"
                );
                if !valid_posix {
                    return Err(ValidationError::new(
                        &locale.regex_escape,
                        &locale.regex_escape_msg,
                    ));
                }
            }
        }
    }

    // 3. Используем библиотеку regex
    if let Err(e) = Regex::new(pattern) {
        let error_str = e.to_string();

        let reverse_range_msg;
        let (title, msg) = if error_str.contains("character class range") {
            let (bad, fixed) = error_str
                .split_whitespace()
                .find_map(|tok| {
                    let clean = tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '-');
                    let (a, b) = clean.split_once('-')?;
                    if a.chars().count() == 1 && b.chars().count() == 1 {
                        Some((format!("{}-{}", a, b), format!("{}-{}", b, a)))
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| ("z-a".to_string(), "a-z".to_string()));

            reverse_range_msg =
                crate::utils::fmt_msg(&locale.regex_reverse_range_msg, &[&bad, &fixed]);
            (&locale.regex_reverse_range, &reverse_range_msg)
        } else if error_str.contains("unclosed character class") {
            (
                &locale.regex_unclosed_class,
                &locale.regex_unclosed_class_msg,
            )
        } else if error_str.contains("unopened group") {
            (
                &locale.regex_unopened_group,
                &locale.regex_unopened_group_msg,
            )
        } else if error_str.contains("unclosed group") || error_str.contains("group") {
            (
                &locale.regex_unclosed_group,
                &locale.regex_unclosed_group_msg,
            )
        } else if error_str.contains("repetition") {
            (&locale.regex_repetition, &locale.regex_repetition_msg)
        } else if error_str.contains("incomplete escape") {
            (
                &locale.regex_trailing_backslash,
                &locale.regex_trailing_backslash_msg,
            )
        } else if error_str.contains("escape")
            || error_str.contains("hexadecimal")
            || error_str.contains("Unicode")
            || error_str.contains("ASCII character class")
        {
            (&locale.regex_escape, &locale.regex_escape_msg)
        } else {
            return Err(ValidationError::new(
                &locale.regex_invalid,
                &locale.regex_invalid_msg.replacen("{}", &error_str, 1),
            ));
        };

        return Err(ValidationError::new(title, msg));
    }

    Ok(())
}

// === EMAIL ===
pub fn validate_email(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    let text = text.trim_start_matches('\u{FEFF}');

    if text.is_empty() {
        return Err(ValidationError::new(
            &locale.email_empty,
            &locale.email_empty_msg,
        ));
    }

    // 1. Если есть запятая — это список email-ов. Проверяем каждый.
    if text.contains(',') {
        let parts: Vec<&str> = text.split(',').map(|s| s.trim()).collect();
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() {
                return Err(ValidationError::new(
                    &locale.email_empty_part,
                    &locale
                        .email_empty_part_msg
                        .replacen("{}", &(i + 1).to_string(), 1),
                ));
            }
            // Проверяем каждый email отдельно
            if let Err(e) = validate_single_email(part, locale) {
                // Если ошибка, добавляем индекс элемента в списке
                return Err(ValidationError::new(
                    &e.title,
                    &locale
                        .email_list_item_prefix
                        .replacen("{}", &(i + 1).to_string(), 1)
                        .replacen("{}", &e.message, 1),
                ));
            }
        }
        return Ok(()); // Все email-ы в списке валидны
    }

    // 2. Если запятой нет — проверяем как один email
    validate_single_email(text, locale)
}

// Вспомогательная функция для проверки ОДНОГО email
fn validate_single_email(text: &str, locale: &Locale) -> Result<(), ValidationError> {
    if text.is_empty() {
        return Err(ValidationError::new(
            &locale.email_empty,
            &locale.email_empty_msg,
        ));
    }

    // 1. Проверка на число (например, "2962")
    if text.chars().all(|c| c.is_ascii_digit()) {
        return Err(ValidationError::new(
            &locale.email_number_instead,
            &locale.email_number_instead_msg,
        ));
    }

    // 2. Длина
    if text.chars().count() > 254 {
        return Err(ValidationError::new(
            &locale.email_too_long,
            &locale.email_too_long_msg,
        ));
    }

    // 3. Не-ASCII символы (ловля омоглифов и EAI)
    crate::utils::check_bad_chars_grid(
        text,
        "Email",
        &locale.hint_ascii,
        |c| c.is_ascii(),
        locale,
    )?;

    let text = check_common!(
        text,
        locale,
        email_quotes_forbidden,
        email_quotes_forbidden_msg,
        email_whitespace,
        email_whitespace_msg
    );

    if text
        .chars()
        .any(|c| c.is_whitespace() || c == '\r' || c == '\n' || c == '\t')
    {
        return Err(ValidationError::new(
            &locale.email_whitespace,
            &locale.email_whitespace_msg,
        ));
    }

    // 5. Ровно один @
    let at_count = text.matches('@').count();
    if at_count == 0 {
        return Err(ValidationError::new(
            &locale.email_missing_at,
            &locale.email_missing_at_msg,
        ));
    }
    if at_count > 1 {
        return Err(ValidationError::new(
            &locale.email_multiple_at,
            &locale.email_multiple_at_msg,
        ));
    }

    let parts: Vec<&str> = text.split('@').collect();
    let local_part = parts[0];
    let domain_part = parts[1];

    // 6. Локальная часть
    if local_part.is_empty() {
        return Err(ValidationError::new(
            &locale.email_empty_local,
            &locale.email_empty_local_msg,
        ));
    }
    if local_part.chars().count() > 64 {
        return Err(ValidationError::new(
            &locale.email_local_too_long,
            &locale.email_local_too_long_msg,
        ));
    }
    if local_part.starts_with('.') {
        return Err(ValidationError::new(
            &locale.email_local_starts_dot,
            &locale.email_local_starts_dot_msg,
        ));
    }
    if local_part.ends_with('.') {
        return Err(ValidationError::new(
            &locale.email_local_ends_dot,
            &locale.email_local_ends_dot_msg,
        ));
    }
    if local_part.contains("..") {
        return Err(ValidationError::new(
            &locale.email_local_double_dot,
            &locale.email_local_double_dot_msg,
        ));
    }

    if let Some(bad_char) = local_part
        .chars()
        .find(|c| !c.is_ascii_alphanumeric() && *c != '.' && *c != '_' && *c != '-' && *c != '+')
    {
        let char_display = crate::utils::format_char(bad_char);
        return Err(ValidationError::new(
            &locale.email_bad_local_char,
            &locale
                .email_bad_local_char_msg
                .replacen("{}", &char_display, 1),
        ));
    }

    // 7. Домен
    if domain_part.is_empty() {
        return Err(ValidationError::new(
            &locale.email_empty_domain,
            &locale.email_empty_domain_msg,
        ));
    }
    if domain_part.chars().count() > 253 {
        return Err(ValidationError::new(
            &locale.email_domain_too_long,
            &locale.email_domain_too_long_msg,
        ));
    }
    if domain_part.contains('[') || domain_part.contains(']') {
        return Err(ValidationError::new(
            &locale.email_ip_literal,
            &locale.email_ip_literal_msg,
        ));
    }
    if !domain_part.contains('.') {
        return Err(ValidationError::new(
            &locale.email_no_dot,
            &locale.email_no_dot_msg,
        ));
    }
    if domain_part.starts_with('.') || domain_part.ends_with('.') || domain_part.contains("..") {
        return Err(ValidationError::new(
            &locale.email_bad_domain,
            &locale.email_bad_domain_msg,
        ));
    }
    if let Some(bad_char) = domain_part
        .chars()
        .find(|c| !c.is_ascii_alphanumeric() && *c != '.' && *c != '-')
    {
        let char_display = crate::utils::format_char(bad_char);
        return Err(ValidationError::new(
            &locale.email_bad_domain_char,
            &locale
                .email_bad_domain_char_msg
                .replacen("{}", &char_display, 1),
        ));
    }
    for label in domain_part.split('.') {
        if label.len() > 63 {
            return Err(ValidationError::new(
                &locale.email_domain_too_long,
                &locale.email_domain_too_long_msg,
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ValidationError::new(
                &locale.email_bad_domain,
                &locale.email_bad_domain_msg,
            ));
        }
    }

    // 8. TLD (домен верхнего уровня)
    let tld = domain_part.split('.').last().unwrap_or("");
    if tld.len() < 2 {
        return Err(ValidationError::new(
            &locale.email_short_tld,
            &locale.email_short_tld_msg,
        ));
    }
    if tld.chars().all(|c| c.is_ascii_digit()) {
        return Err(ValidationError::new(
            &locale.email_numeric_tld,
            &locale.email_numeric_tld_msg,
        ));
    }

    Ok(())
}

pub fn parse_url_parts(raw: &str) -> Result<ParsedUrl<'_>, &'static str> {
    let (scheme, rest) = raw.split_once("://").ok_or("missing_scheme")?;
    if scheme.is_empty()
        || !scheme.as_bytes()[0].is_ascii_alphabetic()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        return Err("invalid_scheme");
    }
    // Проверка на двойные :// или /
    if rest.starts_with("://") || (rest.starts_with('/') && !scheme.eq_ignore_ascii_case("file")) {
        return Err("double_scheme");
    }

    // Отделяем authority (до первого '/', '?' или '#')
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let path_and_query = &rest[auth_end..];

    // Для file:///path authority может быть пустым, для остальных схем — обязателен
    if authority.is_empty() && !scheme.eq_ignore_ascii_case("file") {
        return Err("empty_host");
    }

    // Отделяем userinfo (user:pass@) от host:port
    let (userinfo, host_port) = if let Some((u, hp)) = authority.rsplit_once('@') {
        (Some(u), hp)
    } else {
        (None, authority)
    };

    if host_port.is_empty() && !scheme.eq_ignore_ascii_case("file") {
        return Err("empty_host");
    }

    // Разбираем host и port (учитывая IPv6 в квадратных скобках [::1]:8080)
    let (host, port) = if host_port.starts_with('[') {
        let close_bracket = host_port.find(']').ok_or("unclosed_ipv6")?;
        let ipv6_inner = &host_port[1..close_bracket];
        let after_bracket = &host_port[close_bracket + 1..];
        if after_bracket.is_empty() {
            (ipv6_inner, None)
        } else if let Some(p) = after_bracket.strip_prefix(':') {
            (ipv6_inner, Some(p))
        } else {
            return Err("invalid_host");
        }
    } else if let Some((h, p)) = host_port.split_once(':') {
        if p.contains(':') {
            return Err("unbracketed_ipv6");
        }
        (h, Some(p))
    } else {
        (host_port, None)
    };

    if host.is_empty() && !scheme.eq_ignore_ascii_case("file") {
        return Err("empty_host");
    }

    // Отделяем path от query/fragment
    let (path, query) = if let Some((p, q)) = path_and_query.split_once('?') {
        (p, Some(q))
    } else {
        (path_and_query, None)
    };

    Ok(ParsedUrl {
        scheme,
        userinfo,
        host,
        port,
        path,
        query,
    })
}

/// Returns the first percent-encoded C0 control byte or DEL in `value`,
/// including nested encodings such as `%250d` (up to three decoding layers).
pub(crate) fn find_encoded_control(value: &str) -> Option<String> {
    fn hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    fn find_one(value: &str) -> Option<&str> {
        let bytes = value.as_bytes();
        let mut i = 0;
        while i + 2 < bytes.len() {
            if bytes[i] == b'%' {
                if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    let decoded = (hi << 4) | lo;
                    if decoded < 0x20 || decoded == 0x7f {
                        return Some(&value[i..i + 3]);
                    }
                    i += 3;
                    continue;
                }
            }
            i += 1;
        }
        None
    }

    fn decode_once(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    let mut current = value.to_string();
    for _ in 0..3 {
        if let Some(found) = find_one(&current) {
            return Some(found.to_string());
        }
        let decoded = decode_once(&current);
        if decoded == current {
            break;
        }
        current = decoded;
    }
    None
}

pub fn validate_url(val: &str, locale: &Locale) -> Result<(), ValidationError> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::new(
            &locale.url_empty,
            &locale.url_empty_msg,
        ));
    }

    if (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
    {
        let clean = &trimmed[1..trimmed.len() - 1];
        return Err(ValidationError::new(
            &locale.url_quotes_forbidden,
            &locale.url_quotes_forbidden_msg.replacen("{}", clean, 1),
        ));
    }

    if trimmed.chars().any(|c| c.is_whitespace()) {
        return Err(ValidationError::new(
            &locale.url_whitespace,
            &locale.url_whitespace_msg,
        ));
    }

    if let Some(encoded) = find_encoded_control(trimmed) {
        return Err(ValidationError::new(
            &locale.url_encoded_control,
            &locale.url_encoded_control_msg.replacen("{}", &encoded, 1),
        ));
    }

    crate::utils::check_bad_chars_grid(
        trimmed,
        "URL",
        &locale.hint_url,
        |c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '-' | '.'
                        | '_'
                        | '~'
                        | ':'
                        | '/'
                        | '?'
                        | '#'
                        | '['
                        | ']'
                        | '@'
                        | '!'
                        | '$'
                        | '&'
                        | '\''
                        | '('
                        | ')'
                        | '*'
                        | '+'
                        | ','
                        | ';'
                        | '='
                        | '%'
                )
        },
        locale,
    )?;

    let parsed = match parse_url_parts(trimmed) {
        Ok(p) => p,
        Err("missing_scheme") => {
            let clean = trimmed
                .strip_prefix("http:/")
                .or_else(|| trimmed.strip_prefix("https:/"))
                .unwrap_or(trimmed)
                .trim_start_matches(['/', ':']);

            return Err(ValidationError::new(
                &locale.url_missing_scheme,
                &locale.url_missing_scheme_msg.replacen("{}", clean, 1),
            ));
        }
        Err("invalid_scheme") => {
            let fixed = if let Some((scheme, rest)) = trimmed.split_once("://") {
                let clean_scheme: String = scheme
                    .chars()
                    .skip_while(|c| !c.is_ascii_alphabetic())
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '-' || *c == '.')
                    .collect();
                let final_scheme = if clean_scheme.is_empty() {
                    "https"
                } else {
                    &clean_scheme
                };
                format!("{}://{}", final_scheme, rest)
            } else {
                "https://example.com".to_string()
            };
            return Err(ValidationError::new(
                &locale.url_invalid_scheme,
                &locale.url_invalid_scheme_msg.replacen("{}", &fixed, 1),
            ));
        }
        Err("double_scheme") => {
            let fixed = if let Some((scheme, rest)) = trimmed.split_once("://") {
                let cleaned_rest = rest.trim_start_matches([':', '/']);
                format!("{}://{}", scheme, cleaned_rest)
            } else {
                trimmed.to_string()
            };
            return Err(ValidationError::new(
                &locale.url_double_scheme,
                &locale.url_double_scheme_msg.replacen("{}", &fixed, 1),
            ));
        }
        Err("unclosed_ipv6") => {
            return Err(ValidationError::new(
                &locale.url_unclosed_ipv6,
                &locale.url_unclosed_ipv6_msg,
            ));
        }
        Err("unbracketed_ipv6") => {
            // Собираем готовый исправленный URL, оборачивая IPv6-хост в [...]
            let fixed = if let Some((scheme, rest)) = trimmed.split_once("://") {
                let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                let authority = &rest[..auth_end];
                let suffix = &rest[auth_end..];
                let (user_prefix, host_part) = if let Some((u, hp)) = authority.rsplit_once('@') {
                    (format!("{}@", u), hp)
                } else {
                    (String::new(), authority)
                };
                format!("{}://{}[{}]{}", scheme, user_prefix, host_part, suffix)
            } else {
                trimmed.to_string()
            };

            return Err(ValidationError::new(
                &locale.url_unbracketed_ipv6,
                &locale.url_unbracketed_ipv6_msg.replacen("{}", &fixed, 1),
            ));
        }
        Err(_) => {
            return Err(ValidationError::new(
                &locale.url_empty_host,
                &locale.url_empty_host_msg,
            ));
        }
    };

    // Если хост в скобках IPv6 — проверяем его нашим validate_ipv6!
    if trimmed.contains('[') && !parsed.host.is_empty() {
        validate_ipv6(parsed.host, locale)?;
    } else if !parsed.host.is_empty() {
        // Если хост похож на IPv4 (только цифры и точки) — проверяем через validate_ipv4!
        if parsed.host.chars().all(|c| c.is_ascii_digit() || c == '.') {
            validate_ipv4(parsed.host, locale)?;
        } else if parsed.host.starts_with('.')
            || parsed.host.ends_with('.')
            || parsed.host.contains("..")
            || !parsed
                .host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            return Err(ValidationError::new(
                &locale.url_invalid_host,
                &locale.url_invalid_host_msg.replacen("{}", parsed.host, 1),
            ));
        }
    }

    // Если указан порт — проверяем через наш validate_port!
    if let Some(port_str) = parsed.port {
        validate_port(port_str, locale)?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::locales::load_locale;

    #[test]
    fn global_ipv6_zone_id_is_rejected() {
        let locale = load_locale("en");
        assert!(validate_ipv6("2001:db8::1%eth0", &locale).is_err());
        assert!(validate_ipv6("fe80::1%", &locale).is_err());
        assert!(validate_ipv6("fe80::1%eth0", &locale).is_ok());
    }

    #[test]
    fn nested_percent_encoded_control_is_detected() {
        assert!(find_encoded_control("%250d%250a").is_some());
        assert!(find_encoded_control("%0d").is_some());
    }

    #[test]
    fn composite_ipv4_port_requires_valid_ip_and_port() {
        let locale = load_locale("en");
        assert!(validate_ipv4_port("1.1.1.1:27015", &locale).is_ok());
        assert!(validate_ipv4_port("192.168.0.1:1", &locale).is_ok());
        assert!(validate_ipv4_port("1.1.1.1", &locale).is_err());
        assert!(validate_ipv4_port("1.1.1.1:", &locale).is_err());
        assert!(validate_ipv4_port("1.1.1.300:27015", &locale).is_err());
        assert!(validate_ipv4_port("1.1.1.1:70000", &locale).is_err());

        let empty_port = validate_ipv4_port("1.1.1.1:", &locale).unwrap_err();
        assert_eq!(empty_port.title, locale.ipv4_port_empty);
        let missing = validate_ipv4_port("1.1.1.1", &locale).unwrap_err();
        assert_eq!(missing.title, locale.ipv4_port_expected);
    }

    #[test]
    fn composite_ipv6_port_requires_brackets_and_port() {
        let locale = load_locale("en");
        assert!(validate_ipv6_port("[2001:db8::1]:27015", &locale).is_ok());
        assert!(validate_ipv6_port("[::1]:8080", &locale).is_ok());
        assert!(validate_ipv6_port("2001:db8::1:27015", &locale).is_err());
        assert!(validate_ipv6_port("[2001:db8::1]", &locale).is_err());
        assert!(validate_ipv6_port("[2001:db8::1]:", &locale).is_err());
        assert!(validate_ipv6_port("[2001:db8::zzzz]:27015", &locale).is_err());
        assert!(validate_ipv6_port("[2001:db8::1]:99999", &locale).is_err());

        let empty_port = validate_ipv6_port("[::1]:", &locale).unwrap_err();
        assert_eq!(empty_port.title, locale.ipv6_port_empty);
        let missing = validate_ipv6_port("2001:db8::1", &locale).unwrap_err();
        assert_eq!(missing.title, locale.ipv6_port_expected);
    }

    #[test]
    fn composite_cidr_port_accepts_ipv4_and_ipv6_subnets() {
        let locale = load_locale("en");
        assert!(validate_cidr_port("192.168.1.0/24:27015", &locale).is_ok());
        assert!(validate_cidr_port("2001:db8::/64:27015", &locale).is_ok());
        assert!(validate_cidr_port("[2001:db8::]/64:27015", &locale).is_ok());
        assert!(validate_cidr_port("192.168.1.0/24", &locale).is_err());
        assert!(validate_cidr_port("192.168.1.0/24:", &locale).is_err());
        assert!(validate_cidr_port("300.1.1.0/24:27015", &locale).is_err());
        assert!(validate_cidr_port("192.168.1.0/24:70000", &locale).is_err());

        let (normalized, port) =
            split_cidr_port_parts("[2001:db8::]/64:27015").expect("cidr port parts");
        assert_eq!(normalized, "2001:db8::/64");
        assert_eq!(port, "27015");
        let empty_port = validate_cidr_port("192.168.1.0/24:", &locale).unwrap_err();
        assert_eq!(empty_port.title, locale.cidr_port_empty);
    }
}
