/// Largest archive comment carried or written: the ZIP format's own limit.
pub const MAX_COMMENT_BYTES: usize = 65_535;

/// Turns untrusted comment bytes into plain text that is safe to show.
///
/// The result is lossy and for display only; it must never be written back into an archive.
#[must_use]
pub fn sanitize_comment(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .replace("\r\n", "\n")
        .chars()
        .filter(|&c| matches!(c, '\n' | '\t') || !(c.is_control() || is_bidi_control(c)))
        .collect()
}

const fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use super::sanitize_comment;

    #[test]
    fn strips_controls_and_bidi_but_keeps_layout_and_unicode() {
        let raw = "Line 1\r\nLine\t2\u{7}\u{1b}[31m \u{202E}txt\u{2066}.exe\u{200F} Привет\r";
        assert_eq!(
            sanitize_comment(raw.as_bytes()),
            "Line 1\nLine\t2[31m txt.exe Привет"
        );
        assert_eq!(sanitize_comment(&[b'a', 0xFF, b'b', 0]), "a\u{FFFD}b");
    }
}
