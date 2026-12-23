//! Hexadecimal digits: their values, and the digits of a byte.

/// The value of a hexadecimal digit (either case).
#[inline]
pub fn digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The byte written by the two hexadecimal digits that `s` starts with;
/// `None` when it does not start with two.
#[inline]
pub fn pair(s: &[u8]) -> Option<u8> {
    match s {
        [high, low, ..] => Some(digit(*high)? << 4 | digit(*low)?),
        _ => None,
    }
}

/// The two hexadecimal digits of `c`, out of `digits`.
fn of(c: u8, digits: &[u8; 16]) -> [u8; 2] {
    [digits[usize::from(c >> 4)], digits[usize::from(c & 15)]]
}

/// The two lowercase hexadecimal digits of `c`.
pub fn lower(c: u8) -> [u8; 2] {
    of(c, b"0123456789abcdef")
}

/// The two uppercase hexadecimal digits of `c`.
pub fn upper(c: u8) -> [u8; 2] {
    of(c, b"0123456789ABCDEF")
}

/// The lowercase hexadecimal form of `input`, two digits per byte.
pub fn encode(input: &[u8]) -> String {
    input.iter().flat_map(|&c| lower(c)).map(char::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_and_pairs() {
        assert_eq!(digit(b'7'), Some(7));
        assert_eq!(digit(b'b'), Some(11));
        assert_eq!(digit(b'F'), Some(15));
        assert_eq!(digit(b'g'), None);
        assert_eq!(pair(b"4a"), Some(0x4a));
        assert_eq!(pair(b"ffzz"), Some(0xff));
        assert_eq!(pair(b"f"), None);
        assert_eq!(pair(b"fz"), None);
        assert_eq!(pair(b""), None);
    }

    #[test]
    fn digits_of_a_byte() {
        assert_eq!(lower(0xaf), *b"af");
        assert_eq!(upper(0xaf), *b"AF");
        assert_eq!(encode(b"\x00\x7f\xff"), "007fff");
    }
}
