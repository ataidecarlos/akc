fn is_format_or_line_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// Escapes control characters and Unicode direction/format characters so hostile names cannot
/// fake or hide lines in prompts and error messages.
pub fn safe_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if c.is_control() || is_format_or_line_char(c) {
            use std::fmt::Write as _;
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

pub fn strip_windows_prefix(path: &str) -> String {
    #[cfg(windows)]
    {
        if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = path.strip_prefix(r"\\?\") {
            return rest.to_owned();
        }
    }
    path.to_owned()
}

pub fn safe_path(path: &str) -> String {
    safe_text(&strip_windows_prefix(path))
}

/// Removes the OS error number suffix, which is internal detail, from a message.
pub fn clean_os_error(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(start) = rest.find(" (os error ") {
        let after = &rest[start + " (os error ".len()..];
        let Some(end) = after.find(')') else {
            break;
        };
        if end > 0 && after[..end].bytes().all(|b| b.is_ascii_digit()) {
            out.push_str(&rest[..start]);
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[..start + " (os error ".len()]);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_controls_direction_and_line_separators() {
        let hostile = "a\nb\u{1b}[31m\u{202e}txt\u{2028}x";
        let shown = safe_text(hostile);
        assert_eq!(shown, "a\\u{a}b\\u{1b}[31m\\u{202e}txt\\u{2028}x");
        assert!(!shown.contains('\n'));
        assert!(!shown.contains('\u{202e}'));
        assert_eq!(safe_text(r"normal path\file"), r"normal path\file");
    }
}
