pub const PIN_RAW_LEN: usize = 8;
pub const PIN_GROUP_LEN: usize = 4;

/// Strips any non-ASCII-alphanumeric characters, uppercases, and truncates to 8 characters.
pub fn sanitize_pin(raw: &str) -> String {
    raw.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .take(PIN_RAW_LEN)
        .collect()
}

/// Formats an arbitrary raw or pasted PIN string into `XXXX-XXXX` (max 8 alphanumeric chars).
/// Inserts a hyphen automatically after the 4th alphanumeric character once a 5th is present.
pub fn format_pin(raw: &str) -> String {
    let clean = sanitize_pin(raw);
    if clean.len() <= PIN_GROUP_LEN {
        clean
    } else {
        format!("{}-{}", &clean[..PIN_GROUP_LEN], &clean[PIN_GROUP_LEN..])
    }
}

/// Returns `true` when the input contains a complete 8-character alphanumeric PIN.
pub fn is_pin_complete(input: &str) -> bool {
    sanitize_pin(input).len() == PIN_RAW_LEN
}

/// Applies PIN formatting after a single text-edit step while preserving a natural cursor
/// position and letting `Backspace` / `Delete` skip smoothly across the automatic hyphen.
pub fn apply_pin_edit(
    prev_formatted: &str,
    raw_after_edit: &str,
    raw_cursor_char_idx: usize,
    backspace_pressed: bool,
    delete_pressed: bool,
) -> (String, usize) {
    let prev_chars: Vec<char> = prev_formatted.chars().collect();
    let has_hyphen = prev_chars.get(PIN_GROUP_LEN) == Some(&'-');

    if has_hyphen {
        let prev_without_hyphen: String = prev_chars
            .iter()
            .enumerate()
            .filter_map(|(idx, &ch)| (idx != PIN_GROUP_LEN).then_some(ch))
            .collect();

        if raw_after_edit == prev_without_hyphen && raw_cursor_char_idx == PIN_GROUP_LEN {
            if backspace_pressed && prev_chars.len() > PIN_GROUP_LEN {
                let mut adjusted = String::with_capacity(prev_without_hyphen.len());
                for (idx, &ch) in prev_chars.iter().enumerate() {
                    if idx != PIN_GROUP_LEN - 1 && idx != PIN_GROUP_LEN {
                        adjusted.push(ch);
                    }
                }
                let formatted = format_pin(&adjusted);
                let cursor = (PIN_GROUP_LEN - 1).min(formatted.len());
                return (formatted, cursor);
            }
            if delete_pressed && prev_chars.len() > PIN_GROUP_LEN + 1 {
                let mut adjusted = String::with_capacity(prev_without_hyphen.len());
                for (idx, &ch) in prev_chars.iter().enumerate() {
                    if idx != PIN_GROUP_LEN && idx != PIN_GROUP_LEN + 1 {
                        adjusted.push(ch);
                    }
                }
                let formatted = format_pin(&adjusted);
                let cursor = PIN_GROUP_LEN.min(formatted.len());
                return (formatted, cursor);
            }
        }
    }

    let alnum_before_cursor = raw_after_edit
        .chars()
        .take(raw_cursor_char_idx)
        .filter(char::is_ascii_alphanumeric)
        .count()
        .min(PIN_RAW_LEN);

    let formatted = format_pin(raw_after_edit);
    let new_cursor = if formatted.len() <= PIN_GROUP_LEN {
        alnum_before_cursor.min(formatted.len())
    } else if alnum_before_cursor <= PIN_GROUP_LEN {
        alnum_before_cursor
    } else {
        (alnum_before_cursor + 1).min(formatted.len())
    };

    (formatted, new_cursor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_lowercase_alnum_with_hyphen() {
        assert_eq!(format_pin("ab12cd34"), "AB12-CD34");
        assert_eq!(sanitize_pin("ab12cd34"), "AB12CD34");
        assert!(is_pin_complete("ab12cd34"));
    }

    #[test]
    fn handles_pasted_whitespace_and_hyphens() {
        assert_eq!(format_pin("  k7m2 - 9x4q \n\t"), "K7M2-9X4Q");
        assert_eq!(format_pin("a-b-1-2-c-d-3-4"), "AB12-CD34");
        assert_eq!(format_pin("  ab12   cd34  "), "AB12-CD34");
    }

    #[test]
    fn strips_special_chars_and_truncates_to_eight() {
        assert_eq!(format_pin("ab!@#12$%^cd&*34xyz999"), "AB12-CD34");
        assert_eq!(sanitize_pin("ąęść-ab12-cd34!"), "AB12CD34");
        assert_eq!(format_pin("!!!---   "), "");
        assert!(!is_pin_complete("AB12-CD3"));
    }

    #[test]
    fn inserts_hyphen_only_after_fourth_character() {
        assert_eq!(format_pin("a"), "A");
        assert_eq!(format_pin("ab12"), "AB12");
        assert_eq!(format_pin("ab12c"), "AB12-C");
        assert!(!is_pin_complete("AB12"));
        assert!(!is_pin_complete("AB12-C"));
    }

    #[test]
    fn typing_fifth_char_moves_cursor_past_hyphen() {
        let (formatted, cursor) = apply_pin_edit("AB12", "AB12c", 5, false, false);
        assert_eq!(formatted, "AB12-C");
        assert_eq!(cursor, 6);
    }

    #[test]
    fn backspace_on_fifth_char_removes_hyphen_cleanly() {
        let (formatted, cursor) = apply_pin_edit("AB12-C", "AB12-", 5, true, false);
        assert_eq!(formatted, "AB12");
        assert_eq!(cursor, 4);
    }

    #[test]
    fn backspace_right_after_hyphen_skips_hyphen_and_deletes_fourth_char() {
        let (formatted, cursor) = apply_pin_edit("AB12-CD34", "AB12CD34", 4, true, false);
        assert_eq!(formatted, "AB1C-D34");
        assert_eq!(cursor, 3);
    }

    #[test]
    fn delete_right_before_hyphen_skips_hyphen_and_deletes_fifth_char() {
        let (formatted, cursor) = apply_pin_edit("AB12-CD34", "AB12CD34", 4, false, true);
        assert_eq!(formatted, "AB12-D34");
        assert_eq!(cursor, 4);
    }

    #[test]
    fn paste_replaces_and_places_cursor_at_end() {
        let (formatted, cursor) = apply_pin_edit("", "  ab12 - cd34! ", 15, false, false);
        assert_eq!(formatted, "AB12-CD34");
        assert_eq!(cursor, 9);
    }
}
