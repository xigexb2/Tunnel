//! The unicode map of `t:urlDecodeUni` (`SecUnicodeMapFile`).

/// A unicode map (`SecUnicodeMapFile`): the byte that each code point of
/// `%uHHHH` maps to, for the ones that have one.
#[derive(Debug, Clone)]
pub struct UnicodeMap {
    /// One entry per code point (65536).
    bytes: Box<[Option<u8>]>,
}

impl Default for UnicodeMap {
    fn default() -> Self {
        UnicodeMap { bytes: vec![None; 1 << 16].into_boxed_slice() }
    }
}

/// What separates the numbers of a map file.
const SEPARATORS: &[u8] = b" \t\n\r";

impl UnicodeMap {
    /// The map of the code page `code_page` in `text`, the content of a
    /// map file (`unicode.mapping`).
    ///
    /// The file is a list of code pages: a line with the number of the
    /// page and its name, then its entries, `code:byte` in hexadecimal
    /// (`00a0:20`), until the next page. An entry that is not two such
    /// numbers is ignored, and a page that is not in the file gives a map
    /// with the full stops of RFC 3490 only (every map has them).
    pub fn parse(text: &[u8], code_page: u32) -> UnicodeMap {
        let mut map = UnicodeMap::default();
        // http://tools.ietf.org/html/rfc3490#section-3.1
        for code in [0x3002, 0xff61, 0xff0e, 0x002e] {
            map.set(code, b'.');
        }
        let hex16 = |text: &[u8]| std::str::from_utf8(text).ok().and_then(|t| u16::from_str_radix(t, 16).ok());
        let hex8 = |text: &[u8]| std::str::from_utf8(text).ok().and_then(|t| u8::from_str_radix(t, 16).ok());
        // A decimal number, digits only.
        let page = |text: &[u8]| {
            let digits = !text.is_empty() && text.iter().all(u8::is_ascii_digit);
            std::str::from_utf8(text).ok().and_then(|t| t.parse::<u32>().ok()).filter(|_| digits)
        };
        let mut in_page = false;
        let mut entries = false;
        for token in text.split(|c| SEPARATORS.contains(c)).filter(|t| !t.is_empty()) {
            match token.iter().position(|&c| c == b':') {
                // The next page begins.
                None if entries => break,
                None => in_page |= page(token) == Some(code_page),
                Some(colon) if in_page => {
                    entries = true;
                    if let (Some(code), Some(byte)) = (hex16(&token[..colon]), hex8(&token[colon + 1..])) {
                        map.set(code, byte);
                    }
                }
                Some(_) => {}
            }
        }
        map
    }

    /// The byte `code` maps to, if any.
    pub fn get(&self, code: u16) -> Option<u8> {
        self.bytes[usize::from(code)]
    }

    /// Maps `code` to `byte`.
    pub fn set(&mut self, code: u16, byte: u8) {
        self.bytes[usize::from(code)] = Some(byte);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The entries of the code page asked for are read, and only
    /// well-formed ones.
    #[test]
    fn entries() {
        let table = |entries: &str| UnicodeMap::parse(format!("9999 (test)\n{entries}\n\n").as_bytes(), 9999);
        let at = |entries: &str, code: u16| table(entries).get(code);

        assert_eq!(at("0041:42", 0x41), Some(0x42));
        assert_eq!(at("41:42 0043:44", 0x43), Some(0x44));
        assert_eq!(at("0041:42", 0x43), None);
        // The entries of another page are not this page's.
        assert_eq!(at("0041:42\n\n8888 (other)\n0043:44", 0x43), None);
        // An entry that is not `code:byte` in hexadecimal is ignored: a
        // sign, a `0x` prefix, trailing text, a byte above ff.
        for entry in
            ["-41:42", "0x41:0x42", "0041:-42", "0041:142", "10041:42", "zz:42", "41:", ":42", ":::", "0041:42\0"]
        {
            let table = table(&format!("{entry} 0050:51"));
            assert_eq!((table.get(0x41), table.get(0x42), table.get(0)), (None, None, None), "{entry}");
            assert_eq!(table.get(0x50), Some(0x51), "{entry}");
        }
    }

    /// The page is found by its number, written in digits only; one that
    /// is not in the text gives the full stops of RFC 3490 only.
    #[test]
    fn pages() {
        let text = b"1250 (ANSI - Central Europe)\n00a0:20 00a1:21\n\n20127 (US-ASCII)\n0041:61\n";
        let map = UnicodeMap::parse(text, 20127);
        assert_eq!((map.get(0x41), map.get(0xa0)), (Some(0x61), None));
        let map = UnicodeMap::parse(text, 1250);
        assert_eq!((map.get(0x41), map.get(0xa1)), (None, Some(0x21)));
        for map in
            [UnicodeMap::parse(text, 437), UnicodeMap::parse(b"+20127\n0041:61\n", 20127), UnicodeMap::parse(b"", 1)]
        {
            assert_eq!(map.get(0x41), None);
            for code in [0x3002, 0xff61, 0xff0e, 0x002e] {
                assert_eq!(map.get(code), Some(b'.'));
            }
        }
    }
}
