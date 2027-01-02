//! Terminal output sanitization, UTF-8 boundary helpers, and bounded regex compilation.

use regex::{Regex, RegexBuilder};

/// Maximum compiled regex NFA/DFA size (1 MiB) to mitigate pattern DoS.
pub const MAX_REGEX_BYTES: usize = 1 << 20;

/// Compiles a regular expression with explicit NFA and DFA memory limits.
pub fn compile_bounded_regex(pattern: &str) -> std::result::Result<Regex, regex::Error> {
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_BYTES)
        .dfa_size_limit(MAX_REGEX_BYTES)
        .build()
}

/// Returns the largest byte index `<= max_bytes` that lies on a UTF-8 char boundary of `s`.
pub fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Sanitizes untrusted text for terminal/TUI display by stripping ANSI CSI/OSC/DCS/APC
/// escape sequences, C0/DEL (`0x00..=0x1F`, `0x7F`), C1 (`0x80..=0x9F`), and Unicode BiDi
/// controls (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`),
/// capping output at `max_chars` scalar values.
pub fn sanitize_for_terminal(s: &str, max_chars: usize) -> String {
    if max_chars == 0 || s.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(s.len().min(max_chars.saturating_mul(4)));
    let mut chars = s.chars().peekable();
    let mut written = 0usize;

    while let Some(ch) = chars.next() {
        if written >= max_chars {
            break;
        }
        if ch == '\x1b' {
            match chars.peek().copied() {
                // CSI: ESC [ ... final byte 0x40..=0x7E
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC: ESC ] ... BEL or ST (ESC \)
                // DCS/SOS/PM/APC: ESC P|X|^|_ ... BEL or ST (ESC \)
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\x07' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                // Two-byte escape sequence (ESC + 0x40..=0x5F)
                Some(next) if ('@'..='_').contains(&next) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if is_terminal_control_or_bidi(ch) {
            continue;
        }
        out.push(ch);
        written += 1;
    }
    out
}

fn is_terminal_control_or_bidi(ch: char) -> bool {
    let cp = ch as u32;
    cp <= 0x1F
        || cp == 0x7F
        || (0x80..=0x9F).contains(&cp)
        || (0x202A..=0x202E).contains(&cp)
        || (0x2066..=0x2069).contains(&cp)
        || matches!(cp, 0x200E | 0x200F | 0x061C)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_ansi_c0_c1_bidi_and_caps_chars() {
        let hostile = "ok\x1b[31mRED\x1b[0m\x1b]52;c;ZXZpbA==\x07\x1bP1$r\x1b\\\x1b_apc\x1b\\\u{202E}rev\u{2066}iso\u{200E}\u{061C}\x00\x07\x7f\u{0085}\u{009B}31m!";
        let clean = sanitize_for_terminal(hostile, 64);
        assert_eq!(clean, "okREDreviso31m!");
        assert!(!clean.chars().any(is_terminal_control_or_bidi));
        assert_eq!(sanitize_for_terminal("abcdef", 3), "abc");
        assert_eq!(sanitize_for_terminal("abc", 0), "");
    }

    #[test]
    fn floor_char_boundary_handles_multibyte() {
        let s = format!("{}é!", "a".repeat(255));
        assert_eq!(floor_char_boundary(&s, 256), 255);
        assert_eq!(floor_char_boundary(&s, 257), 257);
        assert_eq!(floor_char_boundary(&s, 999), s.len());
    }
}
