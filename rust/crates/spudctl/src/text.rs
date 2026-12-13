//! Checks for text that is shown back to an operator: a receipt reason, a machine's reply.
//! Control characters and the invisible format characters that change how text reads
//! (direction overrides and isolates, zero-width characters, line and paragraph separators)
//! are refused, so stored text reads the same as it displays.

/// Unicode format characters (`Cf`) and separators that change how text around them reads,
/// or hide characters: direction marks, embeddings, overrides and isolates; zero-width
/// space, joiners and the byte-order mark; invisible operators; the line and paragraph
/// separators; interlinear annotation marks; tag characters. `char::is_control` covers the
/// C0 and C1 control ranges and DEL.
pub fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}'
        | '\u{200B}'..='\u{200F}'
        | '\u{2028}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}'
        | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}'
        | '\u{E0001}' | '\u{E0020}'..='\u{E007F}')
}

/// True when `s` holds no control character and no format character.
pub fn is_plain_display_text(s: &str) -> bool {
    s.chars().all(|c| !c.is_control() && !is_format_char(c))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_controls_direction_and_zero_width() {
        for bad in ["a\u{202e}b", "a\u{2066}b", "a\u{200b}b", "a\u{0085}b", "a\u{2028}b", "a\nb", "a\u{7f}b", "\u{feff}a", "a\u{e0041}"] {
            assert!(!is_plain_display_text(bad), "{bad:?}");
        }
        for good in ["state already migrated", "café — naïve", "日本語", ""] {
            assert!(is_plain_display_text(good), "{good:?}");
        }
    }
}
