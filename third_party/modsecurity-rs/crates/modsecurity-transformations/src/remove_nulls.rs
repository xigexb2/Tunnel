//! The `t:removeNulls` transformation: removes NUL bytes.

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    value.retain(|&c| c != 0);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::RemoveNulls;

    #[test]
    fn removes_nul_bytes() {
        assert_eq!(RemoveNulls.of(b"\0a\0\0b\0"), b"ab");
        assert_eq!(RemoveNulls.of(b"\0\0"), b"");
        assert_eq!(RemoveNulls.of(b"a b"), b"a b");
    }
}
