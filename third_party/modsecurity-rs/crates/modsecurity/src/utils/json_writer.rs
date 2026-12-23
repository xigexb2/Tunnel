//! A compact JSON writer, like the yajl generator with ModSecurity's
//! options (compact output, `/` not escaped), producing byte strings: the
//! JSON of the audit log and of the rule messages. Unlike yajl with those
//! options, what it writes is UTF-8: a byte that is not of a UTF-8
//! character is written `\xHH`.

/// A compact JSON writer, like `yajl_gen` with ModSecurity's options.
#[derive(Debug, Default)]
pub struct JsonGen {
    buf: Vec<u8>,
    /// Per open container: (is_map, number of items written).
    stack: Vec<(bool, usize)>,
}

impl JsonGen {
    pub fn new() -> Self {
        Self::default()
    }

    fn before_value(&mut self) {
        if let Some((is_map, n)) = self.stack.last_mut() {
            if *is_map {
                // keys and values alternate: n counts both
                if *n % 2 == 0 {
                    if *n > 0 {
                        self.buf.push(b',');
                    }
                } else {
                    self.buf.push(b':');
                }
            } else if *n > 0 {
                self.buf.push(b',');
            }
            *n += 1;
        }
    }

    /// Writes a string (or a map key), escaped.
    pub fn string(&mut self, s: &[u8]) {
        self.before_value();
        self.buf.push(b'"');
        escape_into(&mut self.buf, s);
        self.buf.push(b'"');
    }

    /// Writes an integer.
    pub fn integer(&mut self, v: i64) {
        self.before_value();
        self.buf.extend_from_slice(v.to_string().as_bytes());
    }

    /// Writes `true` or `false`.
    pub fn bool(&mut self, v: bool) {
        self.before_value();
        self.buf.extend_from_slice(if v { b"true" } else { b"false" });
    }

    /// Opens an object.
    pub fn map_open(&mut self) {
        self.before_value();
        self.buf.push(b'{');
        self.stack.push((true, 0));
    }

    /// Closes the innermost object.
    pub fn map_close(&mut self) {
        self.stack.pop();
        self.buf.push(b'}');
    }

    /// Opens an array.
    pub fn array_open(&mut self) {
        self.before_value();
        self.buf.push(b'[');
        self.stack.push((false, 0));
    }

    /// Closes the innermost array.
    pub fn array_close(&mut self) {
        self.stack.pop();
        self.buf.push(b']');
    }

    /// Writes the object member `key`: `value` (a string).
    pub fn add(&mut self, key: &str, value: &[u8]) {
        self.string(key.as_bytes());
        self.string(value);
    }

    /// Writes the object member `key`: `value` (an integer).
    pub fn add_num(&mut self, key: &str, value: i64) {
        self.string(key.as_bytes());
        self.integer(value);
    }

    /// The JSON written so far.
    #[cfg(test)]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_buf(self) -> Vec<u8> {
        self.buf
    }
}

/// yajl's string escaping (`yajl_string_encode` without solidus escaping),
/// for what is UTF-8 in `s`. A byte that is not of a UTF-8 character is
/// written as the text `\xHH` (yajl writes it as it is: the output was
/// then not JSON, which is UTF-8).
fn escape_into(out: &mut Vec<u8>, s: &[u8]) {
    for chunk in s.utf8_chunks() {
        for &c in chunk.valid().as_bytes() {
            match c {
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'"' => out.extend_from_slice(b"\\\""),
                0x0c => out.extend_from_slice(b"\\f"),
                0x08 => out.extend_from_slice(b"\\b"),
                b'\t' => out.extend_from_slice(b"\\t"),
                c if c < 0x20 => {
                    out.extend_from_slice(b"\\u00");
                    out.extend_from_slice(&modsecurity_codec::hex::upper(c));
                }
                c => out.push(c),
            }
        }
        for &c in chunk.invalid() {
            out.extend_from_slice(b"\\\\x");
            out.extend_from_slice(&modsecurity_codec::hex::lower(c));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use modsecurity_body::json::reader::parse_tree;

    /// A string is written as UTF-8: its characters as they are, the bytes
    /// that are not of one as `\xHH`.
    #[test]
    fn gen_writes_utf8() {
        let mut g = JsonGen::new();
        g.string("caf\u{e9} \u{5e9} \u{1f600}".as_bytes());
        assert_eq!(g.as_bytes(), "\"caf\u{e9} \u{5e9} \u{1f600}\"".as_bytes());
        // A byte alone, a character cut short, an overlong form, a surrogate.
        for (bytes, written) in [
            (&b"a\xffb"[..], r#""a\\xffb""#),
            (b"\xc3", r#""\\xc3""#),
            (b"\xe2\x82", r#""\\xe2\\x82""#),
            (b"\xc0\xaf", r#""\\xc0\\xaf""#),
            (b"\xed\xa0\x80", r#""\\xed\\xa0\\x80""#),
            (b"\xc3\xa9\x80\n", "\"\u{e9}\\\\x80\\n\""),
        ] {
            let mut g = JsonGen::new();
            g.string(bytes);
            assert_eq!(std::str::from_utf8(g.as_bytes()), Ok(written));
            assert!(parse_tree(g.as_bytes()).is_ok());
        }
    }

    #[test]
    fn gen_compact() {
        let mut g = JsonGen::new();
        g.map_open();
        g.add("a", b"x\"y\n");
        g.add_num("n", 5);
        g.string(b"arr");
        g.array_open();
        g.string(b"1");
        g.bool(true);
        g.array_close();
        g.map_close();
        assert_eq!(g.as_bytes(), br#"{"a":"x\"y\n","n":5,"arr":["1",true]}"#);
    }
}
