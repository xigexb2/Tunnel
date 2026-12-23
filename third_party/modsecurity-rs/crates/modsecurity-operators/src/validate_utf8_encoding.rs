//! The `@validateUtf8Encoding` operator: matches when the input is not
//! valid UTF-8.

use crate::{Context, Operator};

/// Why the bytes at a position are not a UTF-8 character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Utf8Error {
    /// The value ends before the character does.
    CharactersMissing,
    /// A byte that cannot be where it is.
    InvalidEncoding,
    /// A character written with more bytes than it needs.
    OverlongCharacter,
    /// A surrogate, or a code point above U+10FFFF.
    RestrictedCharacter,
}

#[derive(Debug)]
pub struct ValidateUtf8Encoding;

/// The length of the UTF-8 character at the start of `s` (RFC 3629).
pub fn detect_utf8_character(s: &[u8]) -> Result<usize, Utf8Error> {
    use Utf8Error::*;
    let Some(&lead) = s.first() else {
        return Err(CharactersMissing);
    };
    // The length the lead byte announces, its bits of the code point, and
    // the first code point that needs that length.
    let (len, lead_bits, smallest) = match lead {
        0x00..=0x7F => return Ok(1),
        0xC0..=0xDF => (2, lead & 0x1F, 0x80),
        0xE0..=0xEF => (3, lead & 0x0F, 0x800),
        0xF0..=0xF4 => (4, lead & 0x07, 0x1_0000),
        // Four bytes that can only be above U+10FFFF.
        0xF5..=0xF7 => return Err(RestrictedCharacter),
        // A continuation byte, or a lead byte of five bytes and more.
        _ => return Err(InvalidEncoding),
    };
    let Some(continuation) = s.get(1..len) else {
        return Err(CharactersMissing);
    };
    if continuation.iter().any(|b| b & 0xC0 != 0x80) {
        return Err(InvalidEncoding);
    }
    let code_point = continuation.iter().fold(u32::from(lead_bits), |d, b| d << 6 | u32::from(b & 0x3F));
    // Surrogates are not characters, nor is anything above U+10FFFF: a
    // lead byte F4 followed by 90 to BF.
    if (0xD800..=0xDFFF).contains(&code_point) || code_point > 0x10_FFFF {
        return Err(RestrictedCharacter);
    }
    if code_point < smallest {
        // It could be written with fewer bytes.
        return Err(OverlongCharacter);
    }
    Ok(len)
}

impl Operator for ValidateUtf8Encoding {
    fn name(&self) -> &'static str {
        "ValidateUtf8Encoding"
    }
    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        let mut i = 0usize;
        while i < input.len() {
            let error = match detect_utf8_character(&input[i..]) {
                Ok(len) => {
                    i += len;
                    continue;
                }
                Err(error) => error,
            };
            let msg = match error {
                Utf8Error::CharactersMissing => {
                    crate::ms_dbg!(
                        cx,
                        8,
                        "Invalid UTF-8 encoding: not enough bytes in character at {}. [offset \"{}\"]",
                        String::from_utf8_lossy(input),
                        i
                    );
                    return true;
                }
                Utf8Error::InvalidEncoding => "Invalid UTF-8 encoding: invalid byte value in character at ",
                Utf8Error::OverlongCharacter => "Invalid UTF-8 encoding: overlong character detected at ",
                Utf8Error::RestrictedCharacter => "Invalid UTF-8 encoding: use of restricted character at ",
            };
            crate::ms_dbg!(cx, 8, "{}{}. [offset \"{}\"]", msg, String::from_utf8_lossy(input), i);
            cx.offset(i, input.len());
            return true;
        }

        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect() {
        use Utf8Error::*;
        let detect = detect_utf8_character;
        assert_eq!(detect(b"a"), Ok(1));
        assert_eq!(detect("é".as_bytes()), Ok(2));
        assert_eq!(detect("€".as_bytes()), Ok(3));
        assert_eq!(detect("😀".as_bytes()), Ok(4));
        assert_eq!(detect(b"\xC3"), Err(CharactersMissing));
        assert_eq!(detect(b"\xC3\x41"), Err(InvalidEncoding));
        assert_eq!(detect(b"\xC0\x80"), Err(OverlongCharacter));
        assert_eq!(detect(b"\xED\xA0\x80"), Err(RestrictedCharacter));
        assert_eq!(detect(b"\xF5\x80\x80\x80"), Err(RestrictedCharacter));
        assert_eq!(detect(b"\xF4\x8F\xBF\xBF"), Ok(4));
        assert_eq!(detect(b"\xF4\x90\x80\x80"), Err(RestrictedCharacter));
        assert_eq!(detect(b"\xFF"), Err(InvalidEncoding));
        assert_eq!(detect(b""), Err(CharactersMissing));
    }

    /// Whether every character of `input` is valid, as the operator walks
    /// it.
    fn valid(input: &[u8]) -> bool {
        let mut i = 0;
        while i < input.len() {
            match detect_utf8_character(&input[i..]) {
                Ok(len) => i += len,
                Err(_) => return false,
            }
        }
        true
    }

    /// Valid is what RFC 3629 (and Rust's `str`) calls UTF-8: every string
    /// of one and two bytes, every three and four byte sequence over the
    /// bytes at the edges of the ranges, and random strings.
    #[test]
    fn valid_is_rfc_3629() {
        use rand::{Rng, SeedableRng};
        let check = |s: &[u8]| assert_eq!(valid(s), std::str::from_utf8(s).is_ok(), "{s:x?}");
        for a in 0..=255u8 {
            check(&[a]);
            for b in 0..=255u8 {
                check(&[a, b]);
            }
        }
        let edges = [0x00, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC2, 0xDF, 0xE0, 0xED, 0xEF];
        let leads = [0xE0, 0xE1, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xF7, 0xF8, 0xFF];
        for &a in &leads {
            for b in 0..=255u8 {
                for &c in &edges {
                    check(&[a, b, c]);
                    for &d in &edges {
                        check(&[a, b, c, d]);
                    }
                }
            }
        }
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let bytes = [0x41, 0x80, 0x8F, 0x90, 0xBF, 0xC2, 0xDF, 0xE0, 0xED, 0xEF, 0xF0, 0xF4, 0xF5];
        for _ in 0..200_000 {
            let s: Vec<u8> = (0..rng.random_range(0..10)).map(|_| bytes[rng.random_range(0..bytes.len())]).collect();
            check(&s);
        }
    }
}
