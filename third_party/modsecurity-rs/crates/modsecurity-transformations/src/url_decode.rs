//! The `t:urlDecode` transformation: decodes the `%XX` escapes, and `+` as
//! a space. An escape that is not two hex digits is kept as it is.

use modsecurity_codec::url;

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    url::decode_form(value);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::UrlDecode;

    #[test]
    fn decodes_escapes_and_plus() {
        assert_eq!(UrlDecode.of(b"a%41+"), b"aA ");
        assert_eq!(UrlDecode.of(b"%2b%2B%00"), b"++\0");
        assert_eq!(UrlDecode.of(b""), b"");
    }

    #[test]
    fn invalid_escapes_are_kept() {
        assert_eq!(UrlDecode.of(b"%zz%4"), b"%zz%4");
        assert_eq!(UrlDecode.of(b"%"), b"%");
        // `%u` is an escape of `t:urlDecodeUni` only.
        assert_eq!(UrlDecode.of(b"%u0041"), b"%u0041");
    }
}
