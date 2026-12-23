//! The escapes of the test vectors of the original ModSecurity
//! (`test-cases/secrules-language-tests`, `test-cases/unit`), read the way
//! its `unit_tests` utility reads them. Included with `#[path]` by the
//! engine's `unit_tests` utility and by `read.rs` here.

/// `json2bin`: replaces `\xHH` and `\uHHHH` escapes (written literally in
/// the JSON strings) with the corresponding byte.
pub fn json2bin(s: &mut Vec<u8>) {
    fn hexval(d: &[u8]) -> Option<u32> {
        u32::from_str_radix(std::str::from_utf8(d).ok()?, 16).ok()
    }
    // Each pass finds the first escape and replaces all its occurrences;
    // the \x escapes are processed first, then the \u ones.
    for (prefix, len) in [(b'x', 2usize), (b'u', 4usize)] {
        loop {
            let mut found = None;
            let mut i = 0;
            while i + 2 + len <= s.len() {
                if s[i] == b'\\'
                    && s[i + 1] == prefix
                    && s[i + 2..i + 2 + len].iter().all(|c| c.is_ascii_alphanumeric())
                {
                    found = Some(s[i..i + 2 + len].to_vec());
                    break;
                }
                i += 1;
            }
            let Some(m) = found else {
                break;
            };
            // The leading hex digits of the group, as sscanf("%x") reads
            // them (0 when there are none).
            let digits: Vec<u8> = m[2..].iter().copied().take_while(u8::is_ascii_hexdigit).collect();
            let p = hexval(&digits).unwrap_or(0) as u8;
            let mut out = Vec::with_capacity(s.len());
            let mut j = 0;
            while j < s.len() {
                if s[j..].starts_with(&m) {
                    out.push(p);
                    j += m.len();
                } else {
                    out.push(s[j]);
                    j += 1;
                }
            }
            *s = out;
        }
    }
}
