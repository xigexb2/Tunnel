//! The `t:trim`, `t:trimLeft` and `t:trimRight` transformations: remove
//! whitespace from the ends of the value.

use modsecurity_codec::chars::is_space;

/// `t:trimLeft`: removes leading whitespace.
pub fn left(value: &mut Vec<u8>) {
    let start = value.iter().position(|&c| !is_space(c)).unwrap_or(value.len());
    value.drain(..start);
}

/// `t:trimRight`: removes trailing whitespace.
pub fn right(value: &mut Vec<u8>) {
    let end = value.iter().rposition(|&c| !is_space(c)).map_or(0, |p| p + 1);
    value.truncate(end);
}

/// `t:trim`: removes leading and trailing whitespace.
pub fn both(value: &mut Vec<u8>) {
    right(value);
    left(value);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::{Trim, TrimLeft, TrimRight};

    #[test]
    fn trims() {
        assert_eq!(Trim.of(b" \t a b \r\n"), b"a b");
        assert_eq!(Trim.of(b"a b"), b"a b");
        assert_eq!(TrimLeft.of(b"  x "), b"x ");
        assert_eq!(TrimRight.of(b"  x "), b"  x");
    }

    #[test]
    fn all_c_whitespace_is_trimmed() {
        assert_eq!(Trim.of(b"\x0b\x0c a \x0b\x0c"), b"a");
    }

    #[test]
    fn other_bytes_are_kept() {
        // A non-breaking space is not whitespace here.
        assert_eq!(Trim.of(b"\xa0a\xa0"), b"\xa0a\xa0");
        assert_eq!(Trim.of(b"\0a\0"), b"\0a\0");
    }

    #[test]
    fn empty_and_all_whitespace() {
        for t in [Trim, TrimLeft, TrimRight] {
            assert_eq!(t.of(b""), b"");
            assert_eq!(t.of(b" \t\r\n "), b"");
        }
    }
}
