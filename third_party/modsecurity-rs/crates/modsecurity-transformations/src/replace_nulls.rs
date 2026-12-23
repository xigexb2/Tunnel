//! The `t:replaceNulls` transformation: replaces NUL bytes with spaces.

/// Transforms `value` in place.
pub fn transform(value: &mut [u8]) {
    for c in value.iter_mut() {
        if *c == 0 {
            *c = b' ';
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::Transformation::ReplaceNulls;

    #[test]
    fn replaces_nul_bytes_with_spaces() {
        assert_eq!(ReplaceNulls.of(b"\0a\0b\0\0"), b" a b  ");
        assert_eq!(ReplaceNulls.of(b"ab"), b"ab");
    }
}
