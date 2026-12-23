//! Base64 encoding and decoding, strict (mbedtls) and lenient.
//!
//! Encoding is standard base64 with `=` padding: the `base64` crate gives
//! what `mbedtls_base64_encode` gives. The strict decoder follows
//! `mbedtls_base64_decode`, which the original ModSecurity calls: its
//! exact semantics (which whitespace is tolerated, how padding is
//! validated, ...) are observable through `t:base64Decode`, the tests of
//! the original ModSecurity depend on them, and the `base64` crate decides
//! otherwise, so it is written out here (`mbedtls_decode`, after mbedtls
//! `base64.c`). The lenient decoder ([`decode_lenient`]) skips what
//! is not a digit.

/// `mbedtls_ct_base64_dec_value`: the value of a base64 digit.
#[inline]
fn mbedtls_dec_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// The digits a lenient decoder reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alphabet {
    /// `A-Z a-z 0-9 + /` (RFC 4648, section 4).
    Standard,
    /// The standard alphabet, and `-` and `_` of the URL-safe one.
    WithUrlSafe,
}

impl Alphabet {
    #[inline]
    fn digit(self, c: u8) -> Option<u8> {
        match c {
            b'-' if self == Alphabet::WithUrlSafe => Some(62),
            b'_' if self == Alphabet::WithUrlSafe => Some(63),
            _ => mbedtls_dec_value(c),
        }
    }
}

/// Decodes `src` as `mbedtls_base64_decode` does: `None` on
/// `MBEDTLS_ERR_BASE64_INVALID_CHARACTER`.
///
/// What it accepts, line by line (lines end with `\n` or `\r\n`):
/// digits, then at most two `=` in all, which only line breaks and
/// spaces may follow; spaces only at the end of a line. The digits and
/// the `=` together are a multiple of 4.
///
/// The bytes are written to `out`, which is cleared first; what it holds
/// after a failure is not to be used.
fn mbedtls_decode(src: &[u8], out: &mut Vec<u8>) -> Option<()> {
    out.clear();
    out.reserve(src.len() / 4 * 3);
    // The last digits read, 6 bits each; a full group of 4 is written out.
    let mut group: u32 = 0;
    let mut digits = 0usize;
    let mut padding = 0usize;
    for line in src.split_inclusive(|&c| c == b'\n') {
        let line = match line.strip_suffix(b"\n") {
            Some(line) => line.strip_suffix(b"\r").unwrap_or(line),
            None => line,
        };
        // Spaces at the end of a line are allowed (and only there).
        let digits_end = line.iter().rposition(|&c| c != b' ').map_or(0, |last| last + 1);
        for &c in &line[..digits_end] {
            if c == b'=' {
                padding += 1;
                if padding > 2 {
                    return None;
                }
                continue;
            }
            if padding > 0 {
                return None;
            }
            group = group << 6 | u32::from(mbedtls_dec_value(c)?);
            digits += 1;
            if digits.is_multiple_of(4) {
                out.extend_from_slice(&group.to_be_bytes()[1..]);
            }
        }
    }
    if !(digits + padding).is_multiple_of(4) {
        return None;
    }
    // With at most two `=`, an incomplete group has 2 or 3 digits: 1 or 2
    // bytes.
    match digits % 4 {
        2 => out.push((group << 12).to_be_bytes()[1]),
        3 => out.extend_from_slice(&(group << 6).to_be_bytes()[1..3]),
        _ => {}
    }
    Some(())
}

/// Standard base64 with `=` padding, as `mbedtls_base64_encode`
/// gives it (the `base64` crate). Encoding cannot fail.
pub fn encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(data, &mut out);
    out
}

/// [`encode`] into `out`, which is cleared first.
pub fn encode_into(data: &[u8], out: &mut Vec<u8>) {
    use base64::Engine;
    let engine = &base64::engine::general_purpose::STANDARD;
    out.clear();
    out.resize(base64::encoded_len(data.len(), true).expect("a value that fits in memory"), 0);
    let written = engine.encode_slice(data, out).expect("the length base64 asked for");
    out.truncate(written);
}

/// Strict (mbedtls) decoding; `None` when the input is not valid
/// base64. Spaces at line ends and `\n` / `\r\n` line breaks are
/// accepted.
pub fn decode(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    decode_into(data, &mut out).then_some(out)
}

/// [`decode`] into `out`, which is cleared first: `false` when the input
/// is not valid base64 (and `out` is then not to be used).
pub fn decode_into(data: &[u8], out: &mut Vec<u8>) -> bool {
    mbedtls_decode(data, out).is_some()
}

/// Lenient decoding (`t:base64Decode` and `t:base64DecodeExt`): the
/// digits of `data` are decoded as one stream, and every other byte is
/// skipped wherever it is, `=` too. Two digits left at the end give one
/// byte, three give two, and one gives nothing.
pub fn decode_lenient(data: &[u8], alphabet: Alphabet) -> Vec<u8> {
    let mut out = Vec::new();
    decode_lenient_into(data, alphabet, &mut out);
    out
}

/// [`decode_lenient`] into `out`, which is cleared first.
pub fn decode_lenient_into(data: &[u8], alphabet: Alphabet, out: &mut Vec<u8>) {
    out.clear();
    out.reserve(data.len() / 4 * 3 + 2);
    // The last digits read, 6 bits each; a full group of 4 is written out.
    let mut group: u32 = 0;
    let mut digits = 0usize;
    for value in data.iter().filter_map(|&c| alphabet.digit(c)) {
        group = group << 6 | u32::from(value);
        digits += 1;
        if digits.is_multiple_of(4) {
            out.extend_from_slice(&group.to_be_bytes()[1..]);
        }
    }
    match digits % 4 {
        2 => out.push((group << 12).to_be_bytes()[1]),
        3 => out.extend_from_slice(&(group << 6).to_be_bytes()[1..3]),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_padding() {
        assert_eq!(encode(b""), b"");
        assert_eq!(encode(b"f"), b"Zg==");
        assert_eq!(encode(b"fo"), b"Zm8=");
        assert_eq!(encode(b"foo"), b"Zm9v");
        assert_eq!(encode(b"\xff\xfe\xfd\xfc"), b"//79/A==");
    }

    #[test]
    fn strict_decode() {
        assert_eq!(decode(b"Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(decode(b"Zm9vYg==").unwrap(), b"foob");
        assert_eq!(decode(b"Zm9vYmE=").unwrap(), b"fooba");
        // line breaks and trailing spaces are accepted
        assert_eq!(decode(b"Zm9v\r\nYmFy  ").unwrap(), b"foobar");
        assert_eq!(decode(b"Zm9v  \nYmFy").unwrap(), b"foobar");
        // only spaces: empty output
        assert_eq!(decode(b"   ").unwrap(), b"");
        // a NUL byte is not a digit (a caller that reads a C string cuts
        // the value there first)
        assert!(decode(b"Zm9v\0garbage").is_none());
        // invalid inputs
        assert!(decode(b"Zm9").is_none());
        assert!(decode(b"Zm 9v").is_none());
        assert!(decode(b"Zm9vY===").is_none());
        assert!(decode(b"Zm=v").is_none());
        assert!(decode(b"Zm9v\r").is_none());
        assert!(decode(b"Zm9-").is_none());
    }

    #[test]
    fn lenient_decode() {
        let ext = |data: &[u8]| decode_lenient(data, Alphabet::WithUrlSafe);
        assert_eq!(ext(b"Zm9vYmFy"), b"foobar");
        assert_eq!(ext(b"Zm9vYg"), b"foob");
        assert_eq!(ext(b"Zm9v.YmFy"), b"foobar");
        assert_eq!(ext(b"-_8="), b"\xfb\xff");
        assert_eq!(ext(b""), b"");
        // A `=` is skipped wherever it is: it does not end the value, and
        // it does not empty it.
        assert_eq!(ext(b"Zm9vY="), b"foo");
        assert_eq!(ext(b"Z=m9v=YmFy=="), b"foobar");
        // A final 9 is a digit as any other.
        assert_eq!(ext(b"Zm9v9"), b"foo");
        assert_eq!(ext(b"Zm9vA9"), b"foo\x03");
        // One digit left gives nothing, two a byte, three two bytes.
        assert_eq!(ext(b"Zm9vY"), b"foo");
        assert_eq!(ext(b"Zm9vYm"), b"foob");
        assert_eq!(ext(b"Zm9vYmF"), b"fooba");
        // `-` and `_` are digits of the URL-safe alphabet only.
        assert_eq!(decode_lenient(b"-_8=Zm9v", Alphabet::Standard), b"\xf1\x99\xbd");
        assert_eq!(decode_lenient(b"Zm9v\0-_.Ym Fy", Alphabet::Standard), b"foobar");
    }
}
