//! The `t:hexEncode` transformation: encodes every byte as two lowercase
//! hex digits.

use modsecurity_codec::hex;

/// Transforms `value`, encoding it into `scratch` (the two are swapped).
pub fn transform(value: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    scratch.clear();
    scratch.reserve(value.len() * 2);
    for &c in value.iter() {
        scratch.extend_from_slice(&hex::lower(c));
    }
    std::mem::swap(value, scratch);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::{HexDecode, HexEncode};

    #[test]
    fn encodes_lowercase() {
        assert_eq!(HexEncode.of(b"AB"), b"4142");
        assert_eq!(HexEncode.of(b"\0\xff\n"), b"00ff0a");
        assert_eq!(HexEncode.of(b""), b"");
    }

    /// `t:hexDecode` reverses it, for every byte value.
    #[test]
    fn round_trips() {
        let all: Vec<u8> = (0..=255).collect();
        let encoded = HexEncode.of(&all);
        assert_eq!(encoded.len(), 512);
        assert_eq!(HexDecode.of(&encoded), all);
    }
}
