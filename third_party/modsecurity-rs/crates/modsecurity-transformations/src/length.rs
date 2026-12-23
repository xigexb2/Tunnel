//! The `t:length` transformation: the length of the value in bytes, in
//! decimal digits.

use std::io::Write;

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    let len = value.len();
    value.clear();
    // Writing to a Vec cannot fail.
    let _ = write!(value, "{len}");
}

#[cfg(test)]
mod tests {
    use crate::Transformation::Length;

    #[test]
    fn gives_the_number_of_bytes() {
        assert_eq!(Length.of(b"abcd"), b"4");
        assert_eq!(Length.of(b""), b"0");
        // Bytes, not characters.
        assert_eq!(Length.of("é\0".as_bytes()), b"3");
        assert_eq!(Length.of(&[b'a'; 1000]), b"1000");
    }
}
