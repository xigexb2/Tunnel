//! The `t:urlDecodeUni` transformation: URL decoding that also decodes
//! IIS-style `%uHHHH` sequences, through the `SecUnicodeMapFile` map when
//! one is configured.

use crate::UnicodeMap;
use crate::js_decode::low_byte_of_code_point;
use modsecurity_codec::hex;
use modsecurity_codec::in_place;

/// The escape `s` starts with: the byte it decodes to and its length.
/// `%uHHHH` (IIS) is the byte the map gives for the code point, or its
/// low byte; `%HH` its byte; `+` a space. Anything else, `%u` without four
/// hex digits too, is kept as it is.
fn escape(s: &[u8], map: Option<&UnicodeMap>) -> Option<(u8, usize)> {
    match s {
        [b'%', b'u' | b'U', digits @ ..] => {
            let high = hex::pair(digits)?;
            let low = hex::pair(digits.get(2..)?)?;
            let byte = map
                .and_then(|map| map.get(u16::from_be_bytes([high, low])))
                .unwrap_or_else(|| low_byte_of_code_point(high, low));
            Some((byte, 6))
        }
        [b'%', digits @ ..] => hex::pair(digits).map(|byte| (byte, 3)),
        [b'+', ..] => Some((b' ', 1)),
        _ => None,
    }
}

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>, map: Option<&UnicodeMap>) {
    in_place::decode(value, b"%+", |s| escape(s, map));
}

#[cfg(test)]
mod tests {
    use crate::Transformation::UrlDecodeUni;
    use crate::UnicodeMap;

    #[test]
    fn decodes_without_a_map() {
        assert_eq!(UrlDecodeUni.of(b"%41+%u0042%uff21"), b"A BA");
        assert_eq!(UrlDecodeUni.of(b"%u00"), b"%u00");
        assert_eq!(UrlDecodeUni.of(b"%uzzzz"), b"%uzzzz");
        assert_eq!(UrlDecodeUni.of(b"%4"), b"%4");
        assert_eq!(UrlDecodeUni.of(b"%zz"), b"%zz");
    }

    #[test]
    fn uses_the_unicode_map() {
        let mut map = UnicodeMap::default();
        map.set(0x0391, b'A');
        // mapped, unmapped (lower byte), unmapped full width (+0x20)
        assert_eq!(UrlDecodeUni.of_with_map(b"%u0391%u00e9%uff21", &map), b"A\xe9A");
        // Without a map.
        assert_eq!(UrlDecodeUni.of(b"%u0391"), b"\x91");
    }

    #[test]
    fn upper_case_u() {
        assert_eq!(UrlDecodeUni.of(b"%U0041"), b"A");
    }

    #[test]
    fn incomplete_sequences_are_kept() {
        assert_eq!(UrlDecodeUni.of(b"%u004"), b"%u004");
        assert_eq!(UrlDecodeUni.of(b"%u"), b"%u");
        assert_eq!(UrlDecodeUni.of(b"%u0041%"), b"A%");
        assert_eq!(UrlDecodeUni.of(b"%"), b"%");
        assert_eq!(UrlDecodeUni.of(b""), b"");
    }

    #[test]
    fn plus_is_a_space() {
        assert_eq!(UrlDecodeUni.of(b"a+b%2B"), b"a b+");
    }
}
