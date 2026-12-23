//! The loop of the decoders whose escapes each decode to at most one byte.

use crate::find::first_of;

/// Decodes `value` in place. An escape can only start at a byte of
/// `starts`; there, `escape` reads the input: `Some((byte, len))`
/// when an escape of `len` bytes starts there and decodes to `byte`, `None`
/// to keep the byte as it is. The bytes in between are kept as they are,
/// moved in blocks (found with [`first_of`]).
///
/// An escape is never shorter than what it decodes to, so the output
/// (`value[..write]`) never catches up with the input (`value[read..]`).
#[inline]
pub fn decode(value: &mut Vec<u8>, starts: &[u8], mut escape: impl FnMut(&[u8]) -> Option<(u8, usize)>) {
    decode_or_drop(value, starts, |s| escape(s).map(|(byte, len)| (Some(byte), len)));
}

/// [`decode`] for escapes that may decode to nothing: `Some((None, len))`
/// drops the `len` bytes at the position.
#[inline]
pub fn decode_or_drop(
    value: &mut Vec<u8>,
    starts: &[u8],
    mut escape: impl FnMut(&[u8]) -> Option<(Option<u8>, usize)>,
) {
    let mut read = 0;
    let mut write = 0;
    while let Some(plain) = first_of(starts, &value[read..]) {
        let at = read + plain;
        if plain > 0 && write != read {
            value.copy_within(read..at, write);
        }
        write += plain;
        let (byte, len) = escape(&value[at..]).unwrap_or((Some(value[at]), 1));
        if let Some(byte) = byte {
            value[write] = byte;
            write += 1;
        }
        read = at + len;
    }
    let len = value.len();
    if write != read {
        value.copy_within(read..len, write);
    }
    write += len - read;
    value.truncate(write);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `%XX` decodes, `\` and the byte after it are dropped, `+` is kept.
    fn escape(s: &[u8]) -> Option<(Option<u8>, usize)> {
        match s {
            [b'%', digits @ ..] => crate::hex::pair(digits).map(|byte| (Some(byte), 3)),
            [b'\\', _, ..] => Some((None, 2)),
            _ => None,
        }
    }

    fn decoded(input: &[u8]) -> Vec<u8> {
        let mut value = input.to_vec();
        decode_or_drop(&mut value, b"%\\+", escape);
        value
    }

    #[test]
    fn an_escape_decodes_to_its_byte() {
        assert_eq!(decoded(b"a%41b"), b"aAb");
        assert_eq!(decoded(b"%41"), b"A");
        assert_eq!(decoded(b"%41%42%43"), b"ABC");
        assert_eq!(decoded(b"long text %41 and more %42 after it"), b"long text A and more B after it");
        // What an escape decodes to is not read again.
        assert_eq!(decoded(b"%2541"), b"%41");
    }

    #[test]
    fn an_escape_may_decode_to_nothing() {
        assert_eq!(decoded(b"a\\xb"), b"ab");
        assert_eq!(decoded(b"\\x\\y"), b"");
        assert_eq!(decoded(b"a\\%41"), b"a41");
        assert_eq!(decoded(b"%41\\x%42"), b"AB");
    }

    #[test]
    fn what_is_not_an_escape_is_kept() {
        assert_eq!(decoded(b""), b"");
        assert_eq!(decoded(b"plain"), b"plain");
        assert_eq!(decoded(b"a+b"), b"a+b");
        assert_eq!(decoded(b"%zz%4"), b"%zz%4");
        assert_eq!(decoded(b"%"), b"%");
        assert_eq!(decoded(b"a\\"), b"a\\");
        assert_eq!(decoded(b"%4%41+%"), b"%4A+%");
    }

    /// `escape` is asked at the bytes of `starts` only.
    #[test]
    fn an_escape_starts_at_a_byte_of_starts() {
        let mut asked = Vec::new();
        let mut value = b"a%41\\x+%42".to_vec();
        decode_or_drop(&mut value, b"%", |s| {
            asked.push(s.to_vec());
            escape(s)
        });
        assert_eq!(value, b"aA\\x+B");
        assert_eq!(asked, [b"%41\\x+%42".to_vec(), b"%42".to_vec()]);
    }

    #[test]
    fn decode_is_for_escapes_that_always_give_a_byte() {
        let mut value = b"a%41%zz".to_vec();
        decode(&mut value, b"%", |s| escape(s).map(|(byte, len)| (byte.unwrap(), len)));
        assert_eq!(value, b"aA%zz");
    }
}
