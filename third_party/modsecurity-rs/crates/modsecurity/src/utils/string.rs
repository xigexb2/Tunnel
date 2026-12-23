//! String helpers: hex conversions, splitting, truncation and number parsing.
//!
//! Request data and rule values are byte strings, so the helpers here operate
//! on `&[u8]`/`Vec<u8>`. Helpers that only ever see configuration text also
//! have `&str` conveniences.

pub use modsecurity_codec::chars::{
    escape_quotes, getline_split, is_space, limit_to, split, ssplit_pair, to_hex_if_needed, to_hex_limited,
};
pub use modsecurity_codec::hex::encode as string_to_hex;

/// The bytes of `s`, or `-` when it is missing or empty.
pub fn dash_if_empty(s: Option<&[u8]>) -> &[u8] {
    s.filter(|s| !s.is_empty()).unwrap_or(b"-")
}

/// [`split`] for configuration strings.
pub fn split_str(s: &str, delimiter: char) -> Vec<String> {
    split(s.as_bytes(), delimiter as u8).map(|v| String::from_utf8_lossy(v).into_owned()).collect()
}

/// The number written as `text` in decimal digits only (no sign, no white
/// space), when it fits `T`: how the numbers of a configuration are read.
pub fn parse_digits<T: std::str::FromStr>(text: &str) -> Option<T> {
    let digits = !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit());
    text.parse().ok().filter(|_| digits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_hex_if_needed_matches_format() {
        let all: Vec<u8> = (0..=255).collect();
        for spec in [false, true] {
            let expected: String = all
                .iter()
                .map(|&c| {
                    if !(32..=126).contains(&c) || (spec && (c == 34 || c == 92)) {
                        format!("\\x{:02x}", c)
                    } else {
                        (c as char).to_string()
                    }
                })
                .collect();
            assert_eq!(to_hex_if_needed(&all, spec), expected);
        }
    }

    #[test]
    fn getline_split_matches_getline() {
        let split = |s: &'static [u8]| getline_split(s, b'&').collect::<Vec<_>>();
        assert_eq!(split(b"a&b&"), [&b"a"[..], b"b"]);
        assert_eq!(split(b"&a"), [&b""[..], b"a"]);
        assert!(split(b"").is_empty());
        assert_eq!(split(b"&"), [&b""[..]]);
        assert_eq!(split(b"&&"), [&b""[..], b""]);
        assert_eq!(split(b"a"), [&b"a"[..]]);
    }

    #[test]
    fn limit_and_hex() {
        assert_eq!(limit_to(3, b"abcdef"), b"abc (3 characters omitted)".to_vec());
        assert_eq!(to_hex_if_needed(b"a\x01\"", true), "a\\x01\\x22");
        assert_eq!(to_hex_if_needed(b"a\x01\"", false), "a\\x01\"");
    }
}
