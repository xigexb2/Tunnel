//! Byte classes and small string helpers: searching
//! and splitting with the corner cases of `std::string::find` and
//! `std::getline`, the log escaping and truncation, C string views.

use std::borrow::Cow;

use crate::hex;

/// Whether `x` is an octal digit.
#[inline]
pub fn isodigit(x: u8) -> bool {
    (b'0'..=b'7').contains(&x)
}

/// Whether `c` is white space (`::isspace` in the C locale).
#[inline]
pub fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// `s` cut to `amount` bytes, followed by ` (N characters omitted)` when
/// it was longer.
pub fn limit_to(amount: usize, s: &[u8]) -> Vec<u8> {
    if s.len() > amount {
        let mut ret = s[..amount].to_vec();
        ret.extend_from_slice(format!(" ({} characters omitted)", s.len() - amount).as_bytes());
        return ret;
    }
    s.to_vec()
}

/// Whether [`to_hex_if_needed`] escapes `c`.
#[inline]
fn needs_hex(c: u8, escape_spec: bool) -> bool {
    !(32..=126).contains(&c) || (escape_spec && (c == b'"' || c == b'\\'))
}

/// Appends `s` to `res` as [`to_hex_if_needed`] writes it.
fn push_hex_if_needed(res: &mut String, s: &[u8], escape_spec: bool) {
    for &c in s {
        if needs_hex(c, escape_spec) {
            res.push_str("\\x");
            res.extend(hex::lower(c).map(char::from));
        } else {
            res.push(c as char);
        }
    }
}

/// Escapes non printable bytes as `\xHH` (and, with
/// `escape_spec`, also `"` and `\`). The result is always ASCII.
pub fn to_hex_if_needed(s: &[u8], escape_spec: bool) -> String {
    let mut res = String::with_capacity(s.len());
    push_hex_if_needed(&mut res, s, escape_spec);
    res
}

/// `limit_to(amount, to_hex_if_needed(s, escape_spec))`, escaping only the
/// bytes that are kept: what the logs show of a value, which can be a
/// whole request body.
pub fn to_hex_limited(amount: usize, s: &[u8], escape_spec: bool) -> String {
    let width = |c: u8| if needs_hex(c, escape_spec) { 4 } else { 1 };
    let escaped_len: usize = s.iter().map(|&c| width(c)).sum();
    if escaped_len <= amount {
        return to_hex_if_needed(s, escape_spec);
    }
    // The bytes whose escapes reach `amount`.
    let mut kept = 0;
    let mut len = 0;
    while len < amount {
        len += width(s[kept]);
        kept += 1;
    }
    let mut res = String::with_capacity(len + 32);
    push_hex_if_needed(&mut res, &s[..kept], escape_spec);
    // An escape cut in the middle, as `limit_to` cuts it.
    res.truncate(amount);
    res.push_str(&format!(" ({} characters omitted)", escaped_len - amount));
    res
}

/// `value` with each `"` written `\x22`, for a value that a log line puts
/// between quotes: a value of the request cannot close its field and add
/// fields of its own (log forging). Backslashes stay as they are, so a
/// value without a quote is written as it always was (the format of
/// libmodsecurity 3.0.18, which its tests read).
pub fn escape_quotes(value: &[u8]) -> Cow<'_, [u8]> {
    if !value.contains(&b'"') {
        return Cow::Borrowed(value);
    }
    let mut escaped = Vec::with_capacity(value.len() + 8);
    for &byte in value {
        match byte {
            b'"' => escaped.extend_from_slice(b"\\x22"),
            byte => escaped.push(byte),
        }
    }
    Cow::Owned(escaped)
}

/// The position of the first `needle` in `haystack` at or after `pos`
/// (as `std::string::find`).
pub fn find_from(haystack: &[u8], needle: &[u8], pos: usize) -> Option<usize> {
    memchr::memmem::find(haystack.get(pos..)?, needle).map(|p| p + pos)
}

/// The position of the first `needle` in `haystack`.
pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    find_from(haystack, needle, 0)
}

/// Splits `s` at every `delimiter` as `std::getline` does: a trailing
/// delimiter does not produce an empty trailing element, and an empty input
/// produces nothing.
pub fn getline_split(s: &[u8], delimiter: u8) -> impl Iterator<Item = &[u8]> {
    let s = if s.is_empty() { None } else { Some(s.strip_suffix(&[delimiter]).unwrap_or(s)) };
    s.into_iter().flat_map(move |s| s.split(move |&c| c == delimiter))
}

/// Splits `s` at its first `delimiter`; the second half is empty when
/// there is none.
pub fn ssplit_pair(s: &[u8], delimiter: u8) -> (Vec<u8>, Vec<u8>) {
    match s.iter().position(|&c| c == delimiter) {
        Some(p) => (s[..p].to_vec(), s[p + 1..].to_vec()),
        None => (s.to_vec(), Vec::new()),
    }
}

/// Like [`getline_split`], but an empty input gives one (empty) element.
pub fn split(s: &[u8], delimiter: u8) -> impl Iterator<Item = &[u8]> {
    getline_split(s, delimiter).chain(s.is_empty().then_some(s))
}

/// `s` as C code sees it through a `const char *`: up to its first NUL
/// byte. Used where a value goes to a C function, and where a result the
/// tests expect was defined by one: what follows a NUL byte is ignored.
#[inline]
pub fn c_str(s: &[u8]) -> &[u8] {
    match s.iter().position(|&c| c == 0) {
        Some(end) => &s[..end],
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `to_hex_limited` is `limit_to` of `to_hex_if_needed`, escapes cut
    /// in the middle included: every value of up to 6 bytes over printable,
    /// non printable and specially escaped bytes, at every limit.
    #[test]
    fn to_hex_limited_is_limit_to_of_to_hex() {
        let alphabet = [b'a', 0, b'"', b'\\', 0xff];
        for len in 0..=6u32 {
            for code in 0..5usize.pow(len) {
                let mut s = Vec::new();
                let mut c = code;
                for _ in 0..len {
                    s.push(alphabet[c % 5]);
                    c /= 5;
                }
                for amount in 0..=26 {
                    for spec in [false, true] {
                        let expected = limit_to(amount, to_hex_if_needed(&s, spec).as_bytes());
                        assert_eq!(to_hex_limited(amount, &s, spec).into_bytes(), expected, "{s:?} {amount}");
                    }
                }
            }
        }
    }

    /// The corner cases of `std::string::find`.
    #[test]
    fn find_from_corner_cases() {
        assert_eq!(find(b"abcabc", b"ca"), Some(2));
        assert_eq!(find_from(b"abcabc", b"abc", 1), Some(3));
        assert_eq!(find_from(b"abc", b"", 3), Some(3));
        assert_eq!(find_from(b"abc", b"", 4), None);
        assert_eq!(find_from(b"abc", b"c", 3), None);
        assert_eq!(find(b"", b""), Some(0));
        assert_eq!(find(b"ab", b"abc"), None);
    }
}
