//! The `t:base64DecodeExt` transformation: decodes the base64 digits of
//! the value, of the standard and of the URL-safe alphabet, and skips
//! every other byte.

use modsecurity_codec::base64::{self, Alphabet};

/// Transforms `value`, decoding it into `scratch` (the two are swapped).
pub fn transform(value: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    base64::decode_lenient_into(value, Alphabet::WithUrlSafe, scratch);
    std::mem::swap(value, scratch);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::Base64DecodeExt;

    #[test]
    fn decodes_leniently() {
        assert_eq!(Base64DecodeExt.of(b"Zm9vYmFy"), b"foobar");
        // Missing padding and bytes that are not digits are fine.
        assert_eq!(Base64DecodeExt.of(b"Zm9vYg"), b"foob");
        assert_eq!(Base64DecodeExt.of(b"Zm9v.Ym Fy"), b"foobar");
        // The URL-safe alphabet.
        assert_eq!(Base64DecodeExt.of(b"-_8="), b"\xfb\xff");
        // The header of a JWT (URL-safe, without padding).
        let header = b"eyJwIjoieHh-IiwiYWxnIjoibm9uZSIsInR5cCI6IkpXVCJ9";
        assert_eq!(Base64DecodeExt.of(header), br#"{"p":"xx~","alg":"none","typ":"JWT"}"#);
    }

    /// A byte that is not a digit, a `=` in the middle or one too many,
    /// does not empty the value: what a lenient decoder of the
    /// application reads is what the rule sees.
    #[test]
    fn padding_anywhere_is_skipped() {
        assert_eq!(Base64DecodeExt.of(b"Zm9vY="), b"foo");
        assert_eq!(Base64DecodeExt.of(b"P=HNjcmlwdD4="), b"<script>");
        assert_eq!(Base64DecodeExt.of(b"PHNjc=mlwdD4="), b"<script>");
        assert_eq!(Base64DecodeExt.of(b"VGVzdENhc2Ux9"), b"TestCase1");
        assert_eq!(Base64DecodeExt.of(b""), b"");
        assert_eq!(Base64DecodeExt.of(b"===="), b"");
    }
}
