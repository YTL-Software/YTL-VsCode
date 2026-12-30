use tower_lsp_server::ls_types::{Position, Range, TextEdit};
use ytl_core::formatter::format_source;

pub fn format_document(text: &str) -> Option<TextEdit> {
    let formatted = format_source(text).ok()?;
    if formatted == text {
        return None;
    }

    Some(TextEdit {
        range: Range {
            start: Position::new(0, 0),
            end: end_position(text),
        },
        new_text: formatted,
    })
}

fn end_position(text: &str) -> Position {
    let mut line = 0u32;
    let mut character = 0u32;

    for ch in text.chars() {
        if ch == '\n' {
            line += 1;
            character = 0;
        } else {
            character += ch.len_utf16() as u32;
        }
    }

    Position::new(line, character)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_full_document_edit_with_utf16_end_position() {
        let text = "Server:\n  host \"Привет\"\n";
        let edit = format_document(text).expect("expected edit");
        assert_eq!(edit.range.start, Position::new(0, 0));
        assert_eq!(edit.range.end, Position::new(2, 0));
        assert_eq!(edit.new_text, "Server:\n    host \"Привет\"\n");
    }

    #[test]
    fn returns_no_edit_for_formatted_or_invalid_text() {
        assert!(format_document("Server:\n    host \"dev\"\n").is_none());
        assert!(format_document("Server:\n    motd \"unclosed\n").is_none());
    }

    #[test]
    fn end_position_counts_utf16_units() {
        assert_eq!(end_position("😀"), Position::new(0, 2));
        assert_eq!(end_position("a\r\nb"), Position::new(1, 1));
    }
}
