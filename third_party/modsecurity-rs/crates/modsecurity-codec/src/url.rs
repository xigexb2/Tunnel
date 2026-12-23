//! URL (percent) decoding.

use crate::{hex, in_place};

/// Decodes a form value in place: the `%XX` escapes, and `+` as a space.
/// Invalid escapes are kept as they are; returns how many there are.
pub fn decode_form(value: &mut Vec<u8>) -> usize {
    decode(value, true)
}

/// Decodes the `%XX` escapes of `value` in place; `+` stays. Invalid escapes
/// are kept as they are; returns how many there are.
pub fn decode_percent(value: &mut Vec<u8>) -> usize {
    decode(value, false)
}

fn decode(value: &mut Vec<u8>, plus_to_space: bool) -> usize {
    let mut invalid_count = 0;
    in_place::decode(value, b"%+", |s| match s {
        [b'%', digits @ ..] => {
            let byte = hex::pair(digits);
            invalid_count += usize::from(byte.is_none());
            byte.map(|byte| (byte, 3))
        }
        [b'+', ..] if plus_to_space => Some((b' ', 1)),
        _ => None,
    });
    invalid_count
}

/// Decodes the `%XX` escapes of `src`; invalid escapes are copied as they
/// are.
pub fn percent_decoded(src: &[u8]) -> Vec<u8> {
    let mut out = src.to_vec();
    decode_percent(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonstrict() {
        let mut v = b"a%41+b%zz%4".to_vec();
        assert_eq!(decode_form(&mut v), 2);
        assert_eq!(v, b"aA b%zz%4".to_vec());
    }

    #[test]
    fn uri() {
        assert_eq!(percent_decoded(b"/a%20b%2"), b"/a b%2".to_vec());
        assert_eq!(percent_decoded(b"%"), b"%".to_vec());
    }

    #[test]
    fn plus_is_kept_when_asked() {
        let mut v = b"a+b%20".to_vec();
        assert_eq!(decode_percent(&mut v), 0);
        assert_eq!(v, b"a+b ");
    }

    #[test]
    fn hex_digits_of_either_case() {
        let mut v = b"%4a%4A%c3%A9".to_vec();
        assert_eq!(decode_form(&mut v), 0);
        assert_eq!(v, b"JJ\xc3\xa9");
    }

    #[test]
    fn invalid_escapes_are_counted_and_kept() {
        let mut v = b"%".to_vec();
        assert_eq!(decode_form(&mut v), 1);
        assert_eq!(v, b"%");
        let mut v = b"%%41".to_vec();
        assert_eq!(decode_form(&mut v), 1);
        assert_eq!(v, b"%A");
        let mut v = Vec::new();
        assert_eq!(decode_form(&mut v), 0);
    }

    #[test]
    fn percent_decoded_keeps_plus() {
        assert_eq!(percent_decoded(b"a+b%2B"), b"a+b+".to_vec());
        assert_eq!(percent_decoded(b""), b"".to_vec());
    }
}
