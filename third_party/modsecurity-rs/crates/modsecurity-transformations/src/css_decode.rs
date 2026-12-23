//! The `t:cssDecode` transformation: decodes CSS escape sequences.

use crate::js_decode::low_byte_of_code_point;
use modsecurity_codec::chars::is_space;
use modsecurity_codec::hex;
use modsecurity_codec::in_place;

/// The escape `s` starts with (CSS, after a backslash): what it decodes
/// to and its length.
///
/// - Up to six hex digits: the low byte of their code point, plus 0x20
///   for the full width forms of ASCII (U+FF01 to U+FF5E) when there are
///   at least four digits (and, with more than four, the code point is at
///   most U+FFFF). One white space character after them is part of the
///   escape, and CR LF is one.
/// - A newline of CSS (LF, CR, CR LF or FF): a continuation, which
///   decodes to nothing; so does a backslash at the end.
/// - Any other character: that character.
///
/// References:
/// - <http://www.w3.org/TR/REC-CSS2/syndata.html#q4>
/// - <http://www.unicode.org/roadmaps/>
fn escape(s: &[u8]) -> Option<(Option<u8>, usize)> {
    let [b'\\', rest @ ..] = s else {
        return None;
    };
    let Some(&first) = rest.first() else {
        return Some((None, 1));
    };
    let digits = rest.iter().take(6).take_while(|&&c| hex::digit(c).is_some()).count();
    if digits > 0 {
        let code_point = rest[..digits].iter().fold(0u32, |acc, &c| acc << 4 | u32::from(hex::digit(c).unwrap_or(0)));
        let [.., high, low] = code_point.to_be_bytes();
        let full_width_check = digits == 4 || (digits > 4 && code_point <= 0xffff);
        let byte = if full_width_check { low_byte_of_code_point(high, low) } else { low };
        let space = match &rest[digits..] {
            [b'\r', b'\n', ..] => 2,
            [c, ..] if is_space(*c) => 1,
            _ => 0,
        };
        return Some((Some(byte), 1 + digits + space));
    }
    match rest {
        [b'\r', b'\n', ..] => Some((None, 3)),
        [b'\n' | b'\r' | b'\x0c', ..] => Some((None, 2)),
        _ => Some((Some(first), 2)),
    }
}

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    in_place::decode_or_drop(value, b"\\", escape);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::CssDecode;

    #[test]
    fn decodes() {
        assert_eq!(CssDecode.of(b"\\41 b"), b"Ab");
        assert_eq!(CssDecode.of(b"\\ff21"), b"A"); // full width 'A'... + 0x20
        assert_eq!(CssDecode.of(b"\\0041"), b"A");
        assert_eq!(CssDecode.of(b"a\\"), b"a");
        assert_eq!(CssDecode.of(b"\\\nx"), b"x");
        assert_eq!(CssDecode.of(b"\\zx"), b"zx");
        assert_eq!(CssDecode.of(b"\\a"), b"\x0a");
    }

    /// The newlines of CSS are LF, CR, CR LF and FF: each continues the
    /// line after a backslash, and ends an escape as one character. A
    /// keyword split by one is the keyword for the browser.
    #[test]
    fn every_newline_of_css() {
        for newline in ["\n", "\r", "\r\n", "\x0c"] {
            assert_eq!(CssDecode.of(format!("aler\\{newline}t(1)").as_bytes()), b"alert(1)", "{newline:?}");
            assert_eq!(CssDecode.of(format!("@\\69{newline}mport").as_bytes()), b"@import", "{newline:?}");
            assert_eq!(CssDecode.of(format!("ab\\{newline}").as_bytes()), b"ab", "{newline:?}");
        }
        // Only one newline is taken.
        assert_eq!(CssDecode.of(b"aler\\\r\n\nt"), b"aler\nt");
        assert_eq!(CssDecode.of(b"\\41\r\n\n"), b"A\n");
        assert_eq!(CssDecode.of(b"\\41\n\r"), b"A\r");
    }

    #[test]
    fn hex_escapes_take_up_to_six_digits() {
        assert_eq!(CssDecode.of(b"\\000041"), b"A");
        assert_eq!(CssDecode.of(b"\\0000411"), b"A1");
        // Only the low byte of the code point is kept.
        assert_eq!(CssDecode.of(b"\\141"), b"A");
    }

    #[test]
    fn one_whitespace_after_a_hex_escape_is_dropped() {
        assert_eq!(CssDecode.of(b"\\41  b"), b"A b");
        assert_eq!(CssDecode.of(b"\\41\tb"), b"Ab");
        // Not after other escapes.
        assert_eq!(CssDecode.of(b"\\z b"), b"z b");
    }

    #[test]
    fn full_width_ascii() {
        // Five digits up to U+FFFF are checked too.
        assert_eq!(CssDecode.of(b"\\0ff21"), b"A");
        // Above U+FFFF they are not: the low byte is kept.
        assert_eq!(CssDecode.of(b"\\10ff21"), b"!");
        // U+FF7F is not a full width form of ASCII.
        assert_eq!(CssDecode.of(b"\\ff7f"), b"\x7f");
        assert_eq!(CssDecode.of(b""), b"");
    }
}
