use crate::locales::Locale;
use crate::utils::{fmt_msg, format_bad_chars_grid, format_char};
use crate::validators::ValidationError;

fn decode_percent_once(input: &str) -> Option<String> {
    if !input.contains('%') {
        return None;
    }
    let bytes = input.as_bytes();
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

fn decode_layers(raw: &str) -> String {
    let mut current = raw.to_string();
    for _ in 0..2 {
        match decode_percent_once(&current) {
            Some(next) if next != current => current = next,
            _ => break,
        }
    }
    current
}

fn is_hidden_or_bidi(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00A0}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn bad_chars_error(directive: &str, bad: &[String], locale: &Locale) -> ValidationError {
    let grid = format!("{}\n", format_bad_chars_grid(bad));
    let title = fmt_msg(&locale.common_bad_char, &[directive]);
    let msg = fmt_msg(
        &locale.common_bad_char_msg,
        &[directive, &grid, &locale.hint_ytl_ext],
    );
    ValidationError::new(&title, &msg)
}

fn check_ytl_target(
    raw_path: &str,
    directive: &str,
    title: &str,
    msg_template: &str,
    locale: &Locale,
) -> Result<(), ValidationError> {
    let trimmed = raw_path.trim().trim_matches('"');
    let without_scheme = trimmed.strip_prefix("ytl://").unwrap_or(trimmed);
    let decoded = decode_layers(without_scheme);

    if decoded.is_empty() {
        return Err(ValidationError::new(
            title,
            &msg_template.replacen("{}", without_scheme, 1),
        ));
    }

    let hidden_chars: Vec<String> = decoded
        .chars()
        .filter(|&c| is_hidden_or_bidi(c))
        .map(format_char)
        .collect();

    if !hidden_chars.is_empty() {
        return Err(bad_chars_error(directive, &hidden_chars, locale));
    }

    let normalized = decoded.replace('\\', "/");
    let file_name = normalized.rsplit('/').next().unwrap_or(&normalized);
    let clean_name = file_name
        .split("::")
        .next()
        .unwrap_or(file_name)
        .trim_end_matches(['.', ' ']);

    match clean_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && ext.eq_ignore_ascii_case("ytl") => Ok(()),
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
            let unicode_in_ext: Vec<String> = ext
                .chars()
                .filter(|c| !c.is_ascii())
                .map(format_char)
                .collect();

            if !unicode_in_ext.is_empty() {
                Err(bad_chars_error(directive, &unicode_in_ext, locale))
            } else {
                let dot_ext = format!(".{}", ext);
                Err(ValidationError::new(
                    title,
                    &msg_template.replacen("{}", &dot_ext, 1),
                ))
            }
        }
        _ => {
            let shown = if clean_name.is_empty() {
                without_scheme
            } else {
                clean_name
            };
            Err(ValidationError::new(
                title,
                &msg_template.replacen("{}", shown, 1),
            ))
        }
    }
}

pub fn check_include_target(raw_path: &str, locale: &Locale) -> Result<(), ValidationError> {
    check_ytl_target(
        raw_path,
        "Include",
        &locale.include_invalid_ext,
        &locale.include_invalid_ext_msg,
        locale,
    )
}
