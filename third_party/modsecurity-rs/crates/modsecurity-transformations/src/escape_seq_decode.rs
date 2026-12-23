//! The `t:escapeSeqDecode` transformation: decodes ANSI C escape
//! sequences (`\n`, `\x41`, `\101`, ...).

use modsecurity_codec::chars::isodigit;
use modsecurity_codec::hex;
use modsecurity_codec::in_place;

/// The byte the escape sequence at the start of `seq` (just after its
/// backslash) decodes to, and the length of the sequence; `None` when it
/// is not one.
fn decode_escape(seq: &[u8]) -> Option<(u8, usize)> {
    let byte = match *seq.first()? {
        b'a' => 0x07,
        b'b' => 0x08,
        b'f' => 0x0c,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 0x0b,
        c @ (b'\\' | b'?' | b'\'' | b'"') => c,
        // \xHH
        b'x' | b'X' => return hex::pair(&seq[1..]).map(|byte| (byte, 3)),
        // \O, \OO or \OOO; a value above 0xff keeps its low byte.
        c if isodigit(c) => {
            let digits = seq.iter().take(3).take_while(|&&c| isodigit(c)).count();
            let value = seq[..digits].iter().fold(0u32, |acc, &c| acc * 8 + u32::from(c - b'0'));
            return Some((value as u8, digits));
        }
        _ => return None,
    };
    Some((byte, 1))
}

/// The escape `s` starts with: the byte it decodes to and its length. A
/// backslash before anything but an escape sequence is dropped (the byte
/// after it is kept); a backslash at the end is kept.
fn escape(s: &[u8]) -> Option<(u8, usize)> {
    let [b'\\', rest @ ..] = s else {
        return None;
    };
    let first = *rest.first()?;
    Some(decode_escape(rest).map_or((first, 2), |(byte, len)| (byte, 1 + len)))
}

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    in_place::decode(value, b"\\", escape);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::EscapeSeqDecode;

    #[test]
    fn decodes() {
        assert_eq!(EscapeSeqDecode.of(b"\\n\\x41\\101"), b"\nAA");
        // octal above one byte wraps (strtol result truncated to a byte)
        assert_eq!(EscapeSeqDecode.of(b"\\777"), vec![0xff]);
        assert_eq!(EscapeSeqDecode.of(b"\\xZ"), b"xZ");
        assert_eq!(EscapeSeqDecode.of(b"abc\\"), b"abc\\");
    }

    #[test]
    fn simple_escapes() {
        assert_eq!(EscapeSeqDecode.of(b"\\a\\b\\f\\n\\r\\t\\v"), b"\x07\x08\x0c\n\r\t\x0b");
        assert_eq!(EscapeSeqDecode.of(b"\\\\\\?\\'\\\""), b"\\?'\"");
    }

    #[test]
    fn hex_escapes() {
        assert_eq!(EscapeSeqDecode.of(b"\\X41\\x6a"), b"Aj");
        // One digit is not enough.
        assert_eq!(EscapeSeqDecode.of(b"\\x4"), b"x4");
    }

    #[test]
    fn octal_escapes_take_up_to_three_digits() {
        assert_eq!(EscapeSeqDecode.of(b"\\0"), b"\0");
        assert_eq!(EscapeSeqDecode.of(b"\\12x"), b"\nx");
        assert_eq!(EscapeSeqDecode.of(b"\\1234"), b"S4");
    }

    #[test]
    fn unknown_escapes_keep_the_character() {
        assert_eq!(EscapeSeqDecode.of(b"\\q\\8"), b"q8");
        assert_eq!(EscapeSeqDecode.of(b""), b"");
    }
}
