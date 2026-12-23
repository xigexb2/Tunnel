//! The `t:base64Decode` transformation: decodes the base64 digits of the
//! value, of the standard alphabet, and skips every other byte.

use modsecurity_codec::base64::{self, Alphabet};

/// Transforms `value`, decoding it into `scratch` (the two are swapped).
pub fn transform(value: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    base64::decode_lenient_into(value, Alphabet::Standard, scratch);
    std::mem::swap(value, scratch);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::Base64Decode;

    #[test]
    fn decodes_base64() {
        assert_eq!(Base64Decode.of(b"Zm9vYmFy"), b"foobar");
        assert_eq!(Base64Decode.of(b"aGVsbG8="), b"hello");
        assert_eq!(Base64Decode.of(b"Zm9vYg=="), b"foob");
        assert_eq!(Base64Decode.of(b"Zm9v\r\nYmFy"), b"foobar");
        assert_eq!(Base64Decode.of(b""), b"");
    }

    /// What a lenient decoder of the application reads is what the rule
    /// sees: missing padding, padding in the middle, a byte that is not a
    /// digit and a NUL do not leave the value encoded, and do not cut it.
    #[test]
    fn skips_what_is_not_a_digit() {
        assert_eq!(Base64Decode.of(b"PHNjcmlwdD4"), b"<script>");
        assert_eq!(Base64Decode.of(b"PHNjcmlwdD4=="), b"<script>");
        assert_eq!(Base64Decode.of(b"PHNj=cmlwdD4="), b"<script>");
        assert_eq!(Base64Decode.of(b"PHNj.cmlw dD4="), b"<script>");
        assert_eq!(Base64Decode.of(b"PHNj\0cmlwdD4="), b"<script>");
        assert_eq!(Base64Decode.of(b"Zm9v\0Zm9v"), b"foofoo");
        // The digits of the URL-safe alphabet are not digits here
        // (`t:base64DecodeExt` reads them).
        assert_eq!(Base64Decode.of(b"-PHNjcmlwdD4_"), b"<script>");
    }

    /// A value that is not base64 is decoded too: its bytes that are
    /// digits.
    #[test]
    fn a_value_that_is_not_base64_is_decoded() {
        assert_eq!(Base64Decode.of(b"!!!!"), b"");
        assert_eq!(Base64Decode.of(b"Zm9"), b"fo");
    }
}
