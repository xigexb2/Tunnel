//! The `t:base64Encode` transformation: encodes the value as base64.

use modsecurity_codec::base64;

/// Transforms `value`, encoding it into `scratch` (the two are swapped).
pub fn transform(value: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    base64::encode_into(value, scratch);
    std::mem::swap(value, scratch);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::{Base64Decode, Base64Encode};

    #[test]
    fn encodes_with_padding() {
        assert_eq!(Base64Encode.of(b"foobar"), b"Zm9vYmFy");
        assert_eq!(Base64Encode.of(b"hello"), b"aGVsbG8=");
        assert_eq!(Base64Encode.of(b"foob"), b"Zm9vYg==");
        assert_eq!(Base64Encode.of(b"fooba"), b"Zm9vYmE=");
        assert_eq!(Base64Encode.of(b"\0\xff"), b"AP8=");
        assert_eq!(Base64Encode.of(b""), b"");
    }

    /// `t:base64Decode` reverses it, for every byte value.
    #[test]
    fn round_trips() {
        let all: Vec<u8> = (0..=255).collect();
        for len in 0..=all.len() {
            let value = &all[..len];
            assert_eq!(Base64Decode.of(&Base64Encode.of(value)), value);
        }
    }
}
