use tower_lsp_server::ls_types::{
    Color, ColorInformation, ColorPresentation, ColorPresentationParams, Range, TextEdit,
};
use ytl_core::cst_validator::offset_to_position;
use ytl_core::lexer::{TokenKind, tokenize};

pub const FALLBACK_COLOR: Color = Color {
    red: 0.0,
    green: 0.0,
    blue: 0.0,
    alpha: 1.0,
};

fn parse_hex_pair(hex: &str, fallback: f32) -> f32 {
    u8::from_str_radix(hex, 16)
        .map(|value| value as f32 / 255.0)
        .unwrap_or(fallback)
}

fn parse_hex_color(literal: &str) -> Option<Color> {
    let digits = literal.strip_prefix('#')?;
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }

    match digits.len() {
        3 => {
            let r = &digits[0..1].repeat(2);
            let g = &digits[1..2].repeat(2);
            let b = &digits[2..3].repeat(2);
            Some(Color {
                red: parse_hex_pair(r, 0.0),
                green: parse_hex_pair(g, 0.0),
                blue: parse_hex_pair(b, 0.0),
                alpha: 1.0,
            })
        }
        4 => {
            let r = &digits[0..1].repeat(2);
            let g = &digits[1..2].repeat(2);
            let b = &digits[2..3].repeat(2);
            let a = &digits[3..4].repeat(2);
            Some(Color {
                red: parse_hex_pair(r, 0.0),
                green: parse_hex_pair(g, 0.0),
                blue: parse_hex_pair(b, 0.0),
                alpha: parse_hex_pair(a, 1.0),
            })
        }
        6 => Some(Color {
            red: parse_hex_pair(&digits[0..2], 0.0),
            green: parse_hex_pair(&digits[2..4], 0.0),
            blue: parse_hex_pair(&digits[4..6], 0.0),
            alpha: 1.0,
        }),
        8 => Some(Color {
            red: parse_hex_pair(&digits[0..2], 0.0),
            green: parse_hex_pair(&digits[2..4], 0.0),
            blue: parse_hex_pair(&digits[4..6], 0.0),
            alpha: parse_hex_pair(&digits[6..8], 1.0),
        }),
        _ => None,
    }
}

pub fn color_for_hex_literal(literal: &str) -> Color {
    parse_hex_color(literal).unwrap_or(FALLBACK_COLOR)
}

pub fn get_document_colors(text: &str) -> Vec<ColorInformation> {
    let mut colors = Vec::new();
    let mut offset = 0usize;

    for token in tokenize(text) {
        let start = offset;
        offset += token.text.len();
        if token.kind != TokenKind::HexColor {
            continue;
        }
        colors.push(ColorInformation {
            range: Range {
                start: offset_to_position(text, rowan::TextSize::from(start as u32)),
                end: offset_to_position(text, rowan::TextSize::from(offset as u32)),
            },
            color: color_for_hex_literal(&token.text),
        });
    }

    colors
}

fn to_byte(color: f32) -> u8 {
    let normalized = if color.is_finite() {
        color.clamp(0.0, 1.0)
    } else {
        0.0
    };
    (normalized * 255.0).round() as u8
}

pub fn get_color_presentations(params: &ColorPresentationParams) -> Vec<ColorPresentation> {
    let Color {
        red,
        green,
        blue,
        alpha,
    } = params.color;
    let (r, g, b, a) = (to_byte(red), to_byte(green), to_byte(blue), to_byte(alpha));
    let label = if a == 255 {
        format!("#{r:02X}{g:02X}{b:02X}")
    } else {
        format!("#{r:02X}{g:02X}{b:02X}{a:02X}")
    };

    vec![ColorPresentation {
        label: label.clone(),
        text_edit: Some(TextEdit {
            range: params.range,
            new_text: label,
        }),
        additional_text_edits: None,
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_hex_colors_are_converted() {
        let rgb = color_for_hex_literal("#F00");
        assert_eq!(
            (rgb.red, rgb.green, rgb.blue, rgb.alpha),
            (1.0, 0.0, 0.0, 1.0)
        );

        let rgba = color_for_hex_literal("#F00F");
        assert_eq!(
            (rgba.red, rgba.green, rgba.blue, rgba.alpha),
            (1.0, 0.0, 0.0, 1.0)
        );

        let rrggbb = color_for_hex_literal("#FF0000");
        assert_eq!(
            (rrggbb.red, rrggbb.green, rrggbb.blue, rrggbb.alpha),
            (1.0, 0.0, 0.0, 1.0)
        );

        let rrggbbaa = color_for_hex_literal("#FF0000FF");
        assert_eq!(
            (rrggbbaa.red, rrggbbaa.green, rrggbbaa.blue, rrggbbaa.alpha),
            (1.0, 0.0, 0.0, 1.0)
        );
    }

    #[test]
    fn incomplete_hex_color_uses_safe_fallback() {
        let color = color_for_hex_literal("#FFFFF");
        assert_eq!(
            (color.red, color.green, color.blue, color.alpha),
            (
                FALLBACK_COLOR.red,
                FALLBACK_COLOR.green,
                FALLBACK_COLOR.blue,
                FALLBACK_COLOR.alpha
            )
        );
    }

    #[test]
    fn document_colors_include_incomplete_hex_and_skip_comments() {
        for text in [
            "c #BB1F1F",
            "c #FF00",
            "c #F00",
            "c #F00F",
            "c #FF0000",
            "c #FF0000FF",
            "c #F",
        ] {
            let colors = get_document_colors(text);
            assert_eq!(colors.len(), 1, "expected one color for {text}: {colors:?}");
            for component in [
                colors[0].color.red,
                colors[0].color.green,
                colors[0].color.blue,
                colors[0].color.alpha,
            ] {
                assert!((0.0..=1.0).contains(&component));
            }
        }

        for text in [
            "c 123 # comment",
            "# standalone comment",
            "#allow<security.ipv4.metadata>",
        ] {
            assert!(
                get_document_colors(text).is_empty(),
                "comment/directive must not produce colors: {text}"
            );
        }
    }

    #[test]
    fn document_color_range_covers_hex_literal() {
        let colors = get_document_colors("c #FF00");
        assert_eq!(colors.len(), 1);
        assert_eq!(colors[0].range.start.line, 0);
        assert_eq!(colors[0].range.start.character, 2);
        assert_eq!(colors[0].range.end.line, 0);
        assert_eq!(colors[0].range.end.character, 7);
    }
}
