//! The `t:utf8toUnicode` transformation: replaces each UTF-8 encoded
//! non-ASCII character with `%uHHHH`.

use modsecurity_codec::hex;

/// Appends `%u` followed by the code point in lowercase hex, zero padded to
/// four digits (a code point here has at most 21 bits: six digits).
fn push_code_point(data: &mut Vec<u8>, d: u32) {
    let [_, high, middle, low] = d.to_be_bytes();
    data.extend_from_slice(b"%u");
    if high != 0 {
        let [first, second] = hex::lower(high);
        if first != b'0' {
            data.push(first);
        }
        data.push(second);
    }
    data.extend_from_slice(&hex::lower(middle));
    data.extend_from_slice(&hex::lower(low));
}

/// The code point of the `len` byte UTF-8 sequence (2 to 4 bytes, by its
/// lead byte) at the start of `bytes`; `None` when `bytes` is shorter or a
/// continuation byte does not start with binary 10. Overlong forms,
/// surrogates and values above U+10FFFF are decoded as the others.
fn decode_sequence(bytes: &[u8], len: usize) -> Option<u32> {
    let sequence = bytes.get(..len)?;
    let lead_bits = 0x7f >> len;
    sequence[1..].iter().try_fold(u32::from(sequence[0] & lead_bits), |d, &c| {
        (c & 0xC0 == 0x80).then_some(d << 6 | u32::from(c & 0x3F))
    })
}

/// Transforms `value`, decoding it into `scratch` (the two are swapped).
pub fn transform(value: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    let (input, data) = (&*value, &mut *scratch);
    data.clear();
    data.reserve(input.len());

    let mut i = 0usize;
    while i < input.len() {
        // A run of ASCII bytes other than NUL is copied as it is.
        let run = input[i..].iter().position(|&c| c == 0 || !c.is_ascii()).unwrap_or(input.len() - i);
        data.extend_from_slice(&input[i..i + run]);
        i += run;
        let Some(&c) = input.get(i) else { break };
        // The length of the sequence by its lead byte (RFC 3629).
        let len = match c {
            0x00..=0x7F => 1,
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            // A continuation byte or a byte UTF-8 never uses: copied.
            _ => 0,
        };
        if len <= 1 {
            // A byte that is not the lead byte of a sequence is copied.
            // Known quirk: a NUL that is not the last byte is dropped.
            if !(c == 0 && i + 1 < input.len()) {
                data.push(c);
            }
            i += 1;
            continue;
        }
        // A lead byte that only starts sequences beyond U+10FFFF is copied,
        // and so are the bytes after it, one by one.
        if c >= 0xF5 {
            data.push(c);
            i += 1;
            continue;
        }
        let Some(d) = decode_sequence(&input[i..], len) else {
            // Missing or invalid continuation bytes: the lead byte is
            // dropped, and the bytes after it are read on their own.
            i += 1;
            continue;
        };
        // Beyond U+10FFFF (a lead byte 0xF4 can be): copied as well.
        if d > 0x10FFFF {
            data.push(c);
            i += 1;
            continue;
        }
        // An overlong form (fewer bytes would do) and a surrogate are
        // written as their code point, as any other sequence: what a
        // lenient decoder of the application reads.
        push_code_point(data, d);
        i += len;
    }

    std::mem::swap(value, scratch);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::Utf8ToUnicode;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    #[test]
    fn encodes() {
        assert_eq!(Utf8ToUnicode.of("aé€😀".as_bytes()), b"a%u00e9%u20ac%u1f600");
        assert_eq!(Utf8ToUnicode.of(b"plain"), b"plain");
        // NUL inside the value is dropped, a final NUL is kept
        assert_eq!(Utf8ToUnicode.of(b"a\0b\0"), b"ab\0");
        // truncated / invalid sequences produce nothing for the lead byte
        assert_eq!(Utf8ToUnicode.of(b"ab\xc3"), b"ab");
        assert_eq!(Utf8ToUnicode.of(b"\xc3("), b"(");
        // a lead byte before another one, too
        assert_eq!(Utf8ToUnicode.of(b"\xe2\xc3\xa9\xf0a"), b"%u00e9a");
        assert_eq!(Utf8ToUnicode.of(b"\xf0\x9f\x98"), b"\x9f\x98");
        // An overlong encoding is its code point, and nothing more.
        assert_eq!(Utf8ToUnicode.of(b"\xc0\xaf"), b"%u002f");
        assert_eq!(Utf8ToUnicode.of(b"\xe0\x80\xaf"), b"%u002f");
        assert_eq!(Utf8ToUnicode.of(b"\xf0\x80\x80\xaf"), b"%u002f");
        assert_eq!(Utf8ToUnicode.of(b"\xc0\xbcscript\xc0\xbe"), b"%u003cscript%u003e");
        // invalid first byte copied as is
        assert_eq!(Utf8ToUnicode.of(b"\xff"), b"\xff");
    }

    #[test]
    fn a_surrogate_is_its_code_point() {
        assert_eq!(Utf8ToUnicode.of(b"\xed\xa0\x80"), b"%ud800");
        assert_eq!(Utf8ToUnicode.of(b"a\xed\xbf\xbfb"), b"a%udfffb");
    }

    #[test]
    fn sequences_beyond_u10ffff_are_copied() {
        assert_eq!(Utf8ToUnicode.of(b"\xf5\x80\x80\x80"), b"\xf5\x80\x80\x80");
        assert_eq!(Utf8ToUnicode.of(b"\xf4\x90\x80\x80"), b"\xf4\x90\x80\x80");
        assert_eq!(Utf8ToUnicode.of(b"\xf7\xbf\xbf\xbfx"), b"\xf7\xbf\xbf\xbfx");
        // The last character of Unicode is decoded.
        assert_eq!(Utf8ToUnicode.of(b"\xf4\x8f\xbf\xbf"), b"%u10ffff");
        // What follows is read as any text.
        assert_eq!(Utf8ToUnicode.of(b"a\xf4\x90\x80\x80\xc3\xa9"), b"a\xf4\x90\x80\x80%u00e9");
        // ... also when what follows is not a sequence.
        assert_eq!(Utf8ToUnicode.of(b"\xf7a"), b"\xf7a");
        // A byte UTF-8 never uses is copied.
        assert_eq!(Utf8ToUnicode.of(b"\xf8\x80\x80\x80\x80"), b"\xf8\x80\x80\x80\x80");
    }

    #[test]
    fn stray_continuation_bytes_are_copied() {
        assert_eq!(Utf8ToUnicode.of(b"a\x80b"), b"a\x80b");
        assert_eq!(Utf8ToUnicode.of(b""), b"");
    }

    /// A valid UTF-8 text without NUL: its ASCII characters as they are,
    /// every other one as `%u` and its code point.
    #[test]
    fn gives_the_code_points_of_valid_utf8() {
        let mut rng = StdRng::seed_from_u64(1);
        // A character of each encoded length; `None` for a surrogate.
        let character = |rng: &mut StdRng| {
            let range = [1..0x80, 0x80..0x800, 0x800..0x1_0000, 0x1_0000..0x11_0000][rng.random_range(0..4)].clone();
            char::from_u32(rng.random_range(range))
        };
        for _ in 0..20_000 {
            let text: String = (0..rng.random_range(0..30)).filter_map(|_| character(&mut rng)).collect();
            let expected: String = text
                .chars()
                .map(|c| if c.is_ascii() { c.to_string() } else { format!("%u{:04x}", u32::from(c)) })
                .collect();
            assert_eq!(Utf8ToUnicode.of(text.as_bytes()), expected.into_bytes(), "{text:?}");
        }
    }

    #[test]
    fn every_code_point_is_written_as_format_writes_it() {
        for d in 0..1 << 21 {
            let mut data = Vec::new();
            super::push_code_point(&mut data, d);
            assert_eq!(data, format!("%u{d:04x}").into_bytes());
        }
    }
}
