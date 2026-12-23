//! Which character encodings an XML body may be in.
//!
//! libxml2 decodes a body in the encoding that its first bytes show or
//! that its XML declaration names, and the rules see the decoded text. An
//! encoding that does not read the ASCII bytes as ASCII turns plain ASCII
//! text into other letters: the 7-bit national variants (KOI-7,
//! ISO646-DE), the EBCDIC code pages, UTF-7, and the multi-byte sets in
//! which a byte after the first can be an ASCII one (Shift_JIS, Big5, GBK,
//! GB18030, ISO-2022). The rules would then read something else than an
//! application that decodes the body as UTF-8, or by its Content-Type.
//!
//! A body is accepted in an encoding that keeps ASCII as it is, and in
//! UTF-16 or UCS-4 when its first bytes say so: nothing reads such a body
//! as anything else. That is decided from the body and from what libxml2
//! did, not from a name alone: the first bytes give the family of the
//! body, and both the encoding that the XML declaration names and the
//! decoder libxml2 used must be of that family. A body that starts as
//! EBCDIC is refused whatever it declares, and so is one that declares
//! UTF-16 in a prolog written in ASCII.

use modsecurity_native::libxml2::Outcome;

/// Encodings that read a body alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    /// Every ASCII byte is its ASCII character, and no other byte is.
    Ascii,
    Utf16,
    Ucs4,
}

/// The names of the accepted encodings, in capitals and without
/// punctuation.
const NAMES: [(Family, &[&str]); 3] = [
    (
        Family::Ascii,
        &[
            "UTF8",
            "USASCII",
            "ASCII",
            "ISOLATIN1",
            "LATIN1",
            "LATIN2",
            "LATIN3",
            "LATIN4",
            "LATIN5",
            "LATIN6",
            "LATIN7",
            "LATIN8",
            "LATIN9",
            "LATIN10",
            "ISO88591",
            "ISO88592",
            "ISO88593",
            "ISO88594",
            "ISO88595",
            "ISO88596",
            "ISO88597",
            "ISO88598",
            "ISO88599",
            "ISO885910",
            "ISO885911",
            "ISO885913",
            "ISO885914",
            "ISO885915",
            "ISO885916",
            "WINDOWS1250",
            "WINDOWS1251",
            "WINDOWS1252",
            "WINDOWS1253",
            "WINDOWS1254",
            "WINDOWS1255",
            "WINDOWS1256",
            "WINDOWS1257",
            "WINDOWS1258",
            "WINDOWS874",
            "CP1250",
            "CP1251",
            "CP1252",
            "CP1253",
            "CP1254",
            "CP1255",
            "CP1256",
            "CP1257",
            "CP1258",
            "CP874",
            "KOI8R",
            "KOI8U",
            "TIS620",
            // Multi-byte, with every byte of a multi-byte character above
            // the ASCII ones.
            "EUCJP",
            "EUCKR",
            "EUCCN",
            "GB2312",
        ],
    ),
    (Family::Utf16, &["UTF16", "UTF16LE", "UTF16BE", "UCS2", "UCS2LE", "UCS2BE", "ISO10646UCS2"]),
    (Family::Ucs4, &["UCS4", "UCS4LE", "UCS4BE", "ISO10646UCS4", "UTF32", "UTF32LE", "UTF32BE"]),
];

/// The family of the encoding `name`, `None` for one that is not accepted.
/// Case and punctuation do not count: `utf-8`, `UTF8` and `Utf_8` are one
/// name.
fn family_of_name(name: &[u8]) -> Option<Family> {
    let written = || name.iter().filter(|byte| byte.is_ascii_alphanumeric()).map(u8::to_ascii_uppercase);
    NAMES.iter().find(|(_, names)| names.iter().any(|known| written().eq(known.bytes()))).map(|(family, _)| *family)
}

/// The family that the first bytes of `body` show, `None` for EBCDIC:
/// UTF-16 for its byte order mark or `<?` in it, UCS-4 for `<` in it (in
/// any byte order), and else an encoding that keeps ASCII. These are the
/// signatures of the XML specification (appendix F), which libxml2
/// chooses its decoder by.
fn family_of_start(body: &[u8]) -> Option<Family> {
    match body {
        [0, 0, 0, b'<', ..] | [b'<', 0, 0, 0, ..] | [0, 0, b'<', 0, ..] | [0, b'<', 0, 0, ..] => Some(Family::Ucs4),
        // `<?xm` in EBCDIC.
        [0x4C, 0x6F, 0xA7, 0x94, ..] => None,
        [b'<', 0, b'?', 0, ..] | [0, b'<', 0, b'?', ..] | [0xFE, 0xFF, ..] | [0xFF, 0xFE, ..] => Some(Family::Utf16),
        _ => Some(Family::Ascii),
    }
}

/// Whether `body`, which libxml2 read with `outcome`, is in an accepted
/// encoding.
pub(super) fn is_accepted(body: &[u8], outcome: &Outcome) -> bool {
    let Some(family) = family_of_start(body) else {
        return false;
    };
    // A body without an encoding in its declaration is in the one of its
    // first bytes. A context that no longer has its input cannot name its
    // decoder: the first bytes and the declaration are what there is.
    let of_family = |name: &Option<Vec<u8>>| name.as_deref().is_none_or(|name| family_of_name(name) == Some(family));
    of_family(&outcome.declared_encoding) && of_family(&outcome.decoder)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_read_without_case_and_punctuation() {
        for name in ["UTF-8", "utf8", "Utf_8", "US-ASCII", "iso-8859-1", "ISO_8859-15", "latin1", "Windows-1252"] {
            assert_eq!(family_of_name(name.as_bytes()), Some(Family::Ascii), "{name}");
        }
        for name in ["cp1251", "KOI8-R", "TIS-620", "EUC-JP", "euc-kr", "GB2312"] {
            assert_eq!(family_of_name(name.as_bytes()), Some(Family::Ascii), "{name}");
        }
        for name in ["UTF-16", "utf-16le", "UTF16BE", "UCS-2", "ISO-10646-UCS-2"] {
            assert_eq!(family_of_name(name.as_bytes()), Some(Family::Utf16), "{name}");
        }
        for name in ["UCS-4", "UTF-32", "utf-32be", "UCS-4LE", "ISO-10646-UCS-4"] {
            assert_eq!(family_of_name(name.as_bytes()), Some(Family::Ucs4), "{name}");
        }
        // Encodings that give ASCII bytes another meaning, and names that
        // only start like an accepted one.
        let refused = [
            "KOI-7",
            "ISO646-DE",
            "ISO-2022-JP",
            "UTF-7",
            "Shift_JIS",
            "Big5",
            "GBK",
            "GB18030",
            "IBM037",
            "EBCDIC-US",
            "ISO-8859-12",
            "ISO-8859-17",
            "UTF-80",
            "UTF",
            "",
            "CP437",
            "EUC-JP-MS",
        ];
        for name in refused {
            assert_eq!(family_of_name(name.as_bytes()), None, "{name}");
        }
    }

    #[test]
    fn the_first_bytes_give_the_family() {
        let ascii: [&[u8]; 6] = [b"<?xml version", b"<r/>", b"\xEF\xBB\xBF<r/>", b"", b"<", b"  <r/>"];
        for body in ascii {
            assert_eq!(family_of_start(body), Some(Family::Ascii), "{body:?}");
        }
        let utf16: [&[u8]; 4] = [b"\xFF\xFE<\0r\0", b"\xFE\xFF\0<\0r", b"<\0?\0x\0", b"\0<\0?\0x"];
        for body in utf16 {
            assert_eq!(family_of_start(body), Some(Family::Utf16), "{body:?}");
        }
        let ucs4: [&[u8]; 4] = [b"<\0\0\0r\0\0\0", b"\0\0\0<\0\0\0r", b"\0\0<\0", b"\0<\0\0"];
        for body in ucs4 {
            assert_eq!(family_of_start(body), Some(Family::Ucs4), "{body:?}");
        }
        assert_eq!(family_of_start(b"\x4C\x6F\xA7\x94\x93\x40"), None);
        // UTF-16 without a mark and without a declaration is not shown.
        assert_eq!(family_of_start(b"<\0r\0/\0>\0"), Some(Family::Ascii));
    }

    /// The first bytes, the declaration and the decoder agree, or the body
    /// is refused.
    #[test]
    fn the_three_agree() {
        let accepted = |body: &[u8], declared: Option<&str>, decoder: Option<&str>| {
            let name = |name: Option<&str>| name.map(|name| name.as_bytes().to_vec());
            is_accepted(
                body,
                &Outcome { declared_encoding: name(declared), decoder: name(decoder), ..Outcome::default() },
            )
        };
        assert!(accepted(b"<r/>", None, Some("UTF-8")));
        assert!(accepted(b"<?xml", Some("ISO-8859-1"), Some("ISO-8859-1")));
        assert!(accepted(b"<?xml", Some("latin1"), None));
        assert!(!accepted(b"<?xml", Some("KOI-7"), Some("KOI-7")));
        // A name that is accepted over a decoder that is not.
        assert!(!accepted(b"<?xml", Some("UTF-8"), Some("IBM037")));
        // UTF-16 declared in an ASCII prolog.
        assert!(!accepted(b"<?xml", Some("UTF-16"), Some("UTF-16")));
        assert!(!accepted(b"<?xml", None, Some("UTF-16LE")));
        assert!(accepted(b"\xFF\xFE<\0", None, Some("UTF-16LE")));
        assert!(accepted(b"\xFF\xFE<\0", Some("UTF-16"), Some("UTF-16LE")));
        assert!(!accepted(b"\xFF\xFE<\0", Some("UTF-8"), Some("UTF-16LE")));
        assert!(accepted(b"<\0\0\0", None, Some("UCS-4LE")));
        // EBCDIC, whatever is said of it.
        assert!(!accepted(b"\x4C\x6F\xA7\x94", Some("UTF-8"), Some("UTF-8")));
    }
}
