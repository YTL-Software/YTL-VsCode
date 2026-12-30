use crate::syntax::SyntaxNode;
use crate::validators::ValidationError;
use std::fs;
use std::path::{Path, PathBuf};

pub fn placeholder_name(raw: &str) -> Option<&str> {
    let name = raw.trim().strip_prefix('$')?;
    let mut chars = name.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some(name)
}

pub fn collect_bad_chars(text: &str, allowed: fn(char) -> bool) -> Vec<char> {
    let mut bad = Vec::new();
    for c in text.chars() {
        if !allowed(c) && !bad.contains(&c) {
            bad.push(c);
        }
    }
    bad
}

pub fn is_invisible_or_control(c: char) -> bool {
    c.is_control()
        || (!c.is_ascii() && c.is_whitespace())
        || matches!(c, '\u{00AD}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

pub fn format_char(c: char) -> String {
    format!("'{}' [U+{:04X}]", c, c as u32)
}

/// Убирает BOM и проверяет запрет на кавычки и пробелы
pub fn check_common<'a>(
    text: &'a str,
    quotes_err: (&str, &str),
    spaces_err: (&str, &str),
    locale: &crate::locales::Locale,
) -> Result<&'a str, ValidationError> {
    let text = text.trim_start_matches('\u{FEFF}');
    if text.contains(['"', '\'']) {
        return Err(ValidationError::new(quotes_err.0, quotes_err.1));
    }
    if text.chars().any(char::is_whitespace) {
        return Err(ValidationError::new(spaces_err.0, spaces_err.1));
    }
    if let Some(inv) = text.chars().find(|&c| is_invisible_or_control(c)) {
        return Err(ValidationError::fmt(
            &locale.common_invisible_char,
            &[],
            &locale.common_invisible_char_msg,
            &[&format_char(inv)],
        ));
    }
    Ok(text)
}

#[macro_export]
macro_rules! check_common {
    ($text:expr, $locale:expr, $q:ident, $q_msg:ident, $s:ident, $s_msg:ident) => {
        $crate::utils::check_common(
            $text,
            (&$locale.$q, &$locale.$q_msg),
            (&$locale.$s, &$locale.$s_msg),
            $locale,
        )?
    };
}

/// Собирает плохие символы в формате "Октет 1: 'f' [U+0066]" (без лишних пробелов в начале)
pub fn collect_part_bad_chars(
    part: &str,
    unit_name: &str,
    index: usize,
    allowed: fn(char) -> bool,
    out: &mut Vec<String>,
) {
    for bad_char in collect_bad_chars(part, allowed) {
        out.push(format!(
            "{} {}: {}",
            unit_name,
            index,
            format_char(bad_char)
        ));
    }
}

/// Форматирует список сеткой по 2 элемента в строке с переносом в начале:
/// "\n  Октет 1: 'f' [U+0066],   Октет 1: 'f' [U+0066]\n  Октет 2: ..."
pub fn format_bad_chars_grid(items: &[String]) -> String {
    let lines: Vec<String> = items
        .chunks(2)
        .map(|pair| format!("  {}", pair.join(",   ")))
        .collect();
    format!("\n{}", lines.join("\n"))
}

/// Безопасно убирает ведущие нули ("010" -> "10", "00" -> "0")
pub fn strip_leading_zeros(part: &str) -> &str {
    let trimmed = part.trim_start_matches('0');
    if trimmed.is_empty() { "0" } else { trimmed }
}

/// Подставляет аргументы вместо `{}` за один проход
pub fn fmt_msg(template: &str, args: &[&str]) -> String {
    let mut out =
        String::with_capacity(template.len() + args.iter().map(|a| a.len()).sum::<usize>());
    let mut rest = template;
    for arg in args {
        if let Some((head, tail)) = rest.split_once("{}") {
            out.push_str(head);
            out.push_str(arg);
            rest = tail;
        } else {
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Единая проверка строки на недопустимые / Unicode символы с выводом в 2 колонки
pub fn check_bad_chars_grid(
    text: &str,
    type_name: &str,
    hint: &str,
    is_allowed: fn(char) -> bool,
    locale: &crate::locales::Locale,
) -> Result<(), crate::validators::ValidationError> {
    let bad_chars: Vec<String> = collect_bad_chars(text, is_allowed)
        .into_iter()
        .map(format_char)
        .collect();

    if !bad_chars.is_empty() {
        let grid = format!("{}\n", format_bad_chars_grid(&bad_chars));
        let title = fmt_msg(&locale.common_bad_char, &[type_name]);
        let msg = fmt_msg(&locale.common_bad_char_msg, &[type_name, &grid, hint]);
        return Err(crate::validators::ValidationError::new(&title, &msg));
    }

    Ok(())
}
/// Единая проверка по сегментам (октеты IPv4, группы IPv6) с выводом в 2 колонки
pub fn check_parts_bad_chars_grid(
    parts: &[&str],
    type_name: &str,
    unit_name: &str,
    hint: &str,
    skip_part: fn(&str) -> bool,
    is_allowed: fn(char) -> bool,
    locale: &crate::locales::Locale,
) -> Result<(), crate::validators::ValidationError> {
    let mut bad_chars_info = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        if skip_part(part) {
            continue;
        }
        collect_part_bad_chars(part, unit_name, i + 1, is_allowed, &mut bad_chars_info);
    }

    if !bad_chars_info.is_empty() {
        let grid = format!("{}\n", format_bad_chars_grid(&bad_chars_info));
        let title = fmt_msg(&locale.common_bad_char, &[type_name]);
        let msg = fmt_msg(&locale.common_bad_char_msg, &[type_name, &grid, hint]);
        return Err(crate::validators::ValidationError::new(&title, &msg));
    }

    Ok(())
}

pub fn check_fake_separators(
    text: &str,
    fakes: &[char],
    err_title: &str,
    err_msg: &str,
) -> Result<(), ValidationError> {
    let found: Vec<String> = text
        .chars()
        .filter(|c| fakes.contains(c))
        .map(format_char)
        .collect();

    if !found.is_empty() {
        let grid = format!("{}\n", format_bad_chars_grid(&found));
        return Err(ValidationError::fmt(err_title, &[], err_msg, &[&grid]));
    }
    Ok(())
}

// Чтение и тд
pub fn resolve_path(path_str: &str, file_dir: &Path, root_path: Option<&Path>) -> PathBuf {
    let clean_path = path_str.replace("//", "/").replace("\\", "/");
    let is_absolute = clean_path.starts_with('/')
        || (cfg!(windows) && clean_path.len() >= 2 && clean_path.chars().nth(1) == Some(':'));

    let mut target_path = if is_absolute {
        PathBuf::from(&clean_path)
    } else if let Some(root) = root_path {
        if clean_path.starts_with("./") || clean_path.starts_with("../") {
            file_dir.join(&clean_path)
        } else {
            root.join(&clean_path)
        }
    } else {
        file_dir.join(&clean_path)
    };

    // Фикс для Windows (если путь это просто "C:")
    if cfg!(windows) && clean_path.len() == 2 && clean_path.ends_with(':') {
        target_path.push("\\");
    }

    target_path
}

pub fn read_ytl_file(path: &Path) -> Option<(String, SyntaxNode)> {
    if let Ok(content) = fs::read_to_string(path) {
        let tokens = crate::lexer::tokenize(&content);
        let cst = crate::cst_parser::parse_to_cst(&tokens);
        let syntax_node = rowan::SyntaxNode::<crate::syntax::YtlLanguage>::new_root(cst);
        Some((content, syntax_node))
    } else {
        None
    }
}

const CST_LUT: &[u8] = include_bytes!("../assets/cst.lut");
const CST_EXT_LUT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cst_ext.lut"));

pub fn block_tag_checksum(s: &str) -> u64 {
    s.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ (b.to_ascii_lowercase() as u64)).wrapping_mul(0x100000001b3)
    })
}

fn xor_stream(data: &[u8], s: &str) -> Vec<u8> {
    let mut state = block_tag_checksum(s);
    let key: Vec<u8> = s.bytes().map(|b| b.to_ascii_lowercase()).collect();

    data.iter()
        .enumerate()
        .map(|(i, &b)| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state = state.wrapping_add(key[i % key.len()] as u64);

            b ^ (state as u8)
        })
        .collect()
}

pub fn decode_fallback_hint(s: &str) -> String {
    if s.is_empty() || CST_LUT.len() <= 256 {
        return String::new();
    }
    let bytes = xor_stream(&CST_LUT[256..], s);
    String::from_utf8(bytes).unwrap_or_default()
}

pub fn decode_ext_hint(s: &str, is_ru: bool) -> String {
    if s.is_empty() || CST_EXT_LUT.is_empty() {
        return String::new();
    }
    let bytes = xor_stream(CST_EXT_LUT, s);
    let full = String::from_utf8(bytes).unwrap_or_default();

    let mut parts = full.split('\0');
    let ru = parts.next().unwrap_or("").trim();
    let en = parts.next().unwrap_or(ru).trim();

    if is_ru {
        ru.to_string()
    } else {
        en.to_string()
    }
}

