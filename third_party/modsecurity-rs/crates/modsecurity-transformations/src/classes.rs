//! Which transformations can change a value, told from the kinds of bytes
//! it has.
//!
//! Most transformations of a rule leave most values as they are:
//! `t:htmlEntityDecode` a value without `&`, `t:lowercase` one without a
//! capital. [`Classes::of`] reads a value once and keeps which kinds of
//! bytes it has; [`Transformation::leaves_unchanged`] then says, without
//! reading the value again, that a transformation would give it back
//! unchanged, so that it need not run. Nothing is kept from one value to
//! the next.
//!
//! The answer may be "it can change" for a value the transformation would
//! in fact leave alone (it then runs, as it did), never the other way: the
//! test of this module applies every transformation to generated values
//! and checks that the ones said to be left unchanged are.

use crate::Transformation;

/// The kinds of bytes a value has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classes(u32);

const UPPER: u32 = 1 << 0;
const LOWER: u32 = 1 << 1;
const PERCENT: u32 = 1 << 2;
const PLUS: u32 = 1 << 3;
const AMPERSAND: u32 = 1 << 4;
const BACKSLASH: u32 = 1 << 5;
const NUL: u32 = 1 << 6;
/// A byte that is not ASCII.
const HIGH: u32 = 1 << 7;
/// White space as C's `isspace` has it.
const SPACE: u32 = 1 << 8;
const SLASH: u32 = 1 << 9;
const STAR: u32 = 1 << 10;
const DASH: u32 = 1 << 11;
const HASH: u32 = 1 << 12;
const LESS_THAN: u32 = 1 << 13;
const DOT: u32 = 1 << 14;
const ZERO: u32 = 1 << 15;
/// `x` or `X`.
const X: u32 = 1 << 16;
/// What `t:cmdLine` removes or replaces besides white space and `\`:
/// `"`, `'`, `^`, `,` and `;`. (It also drops a space before `/` and `(`,
/// which takes a space.)
const COMMAND: u32 = 1 << 17;
/// Any other byte that is not an ASCII letter or digit.
const OTHER: u32 = 1 << 18;
/// The kinds of the ASCII letters and digits.
const PLAIN: u32 = UPPER | LOWER | X | ZERO;

const fn class_of(byte: u8) -> u32 {
    match byte {
        b'A'..=b'Z' if byte == b'X' => UPPER | X,
        b'A'..=b'Z' => UPPER,
        b'a'..=b'z' if byte == b'x' => LOWER | X,
        b'a'..=b'z' => LOWER,
        b'%' => PERCENT,
        b'+' => PLUS,
        b'&' => AMPERSAND,
        b'\\' => BACKSLASH,
        0 => NUL,
        0x80..=0xff => HIGH,
        b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ' => SPACE,
        b'/' => SLASH,
        b'*' => STAR,
        b'-' => DASH,
        b'#' => HASH,
        b'<' => LESS_THAN,
        b'.' => DOT,
        b'0' => ZERO,
        b'"' | b'\'' | b'^' | b',' | b';' => COMMAND,
        b'1'..=b'9' => 0,
        _ => OTHER,
    }
}

static CLASS: [u32; 256] = {
    let mut table = [0; 256];
    let mut byte = 0;
    while byte < 256 {
        table[byte] = class_of(byte as u8);
        byte += 1;
    }
    table
};

impl Classes {
    /// The kinds of bytes of `value`.
    pub fn of(value: &[u8]) -> Classes {
        Classes(value.iter().fold(0, |classes, &byte| classes | CLASS[usize::from(byte)]))
    }

    /// The kinds as a number, to keep with a value
    /// ([`Self::from_bits`] reads it back).
    ///
    /// This exists for the engine, which keeps the kinds of a value with
    /// the value (`VariableValue::byte_summary` of `modsecurity-types`),
    /// so that the rules that look at it do not each read its bytes
    /// again. That crate cannot depend on this one, so it keeps a plain
    /// `u32`; the number means nothing else.
    pub fn bits(self) -> u32 {
        self.0
    }

    /// The kinds that [`Self::bits`] gave.
    pub fn from_bits(bits: u32) -> Classes {
        Classes(bits)
    }

    fn has(self, any_of: u32) -> bool {
        self.0 & any_of != 0
    }

    /// Whether the value is plain: ASCII letters and digits only (an
    /// empty value is).
    pub fn is_plain(self) -> bool {
        !self.has(!PLAIN)
    }
}

impl Transformation {
    /// Whether the transformation gives a plain value ([`Classes::is_plain`])
    /// for every plain value.
    pub fn keeps_plain(self) -> bool {
        use Transformation as T;
        // These change the case of a plain value and nothing else.
        matches!(self, T::LowerCase | T::UpperCase | T::CmdLine) || self.leaves_unchanged(Classes(PLAIN))
    }

    /// Whether the transformation gives back unchanged every value whose
    /// bytes are of these kinds. `false` when it may change one.
    pub fn leaves_unchanged(self, value: Classes) -> bool {
        use Transformation as T;
        let unless = |any_of: u32| !value.has(any_of);
        match self {
            T::None => true,
            T::LowerCase => unless(UPPER),
            T::UpperCase => unless(LOWER),
            T::UrlDecode | T::UrlDecodeUni => unless(PERCENT | PLUS),
            T::HtmlEntityDecode => unless(AMPERSAND),
            T::JsDecode | T::CssDecode | T::EscapeSeqDecode => unless(BACKSLASH),
            T::RemoveNulls | T::ReplaceNulls => unless(NUL),
            // With the bytes of a non-breaking space (0xa0, and 0xc2).
            T::RemoveWhitespace | T::CompressWhitespace => unless(SPACE | HIGH),
            T::Trim | T::TrimLeft | T::TrimRight => unless(SPACE),
            T::ReplaceComments => unless(SLASH | STAR),
            T::RemoveComments | T::RemoveCommentsChar => unless(SLASH | STAR | DASH | HASH | LESS_THAN),
            T::Utf8ToUnicode => unless(HIGH | NUL),
            T::NormalisePath => unless(SLASH | DOT),
            T::NormalisePathWin => unless(SLASH | DOT | BACKSLASH),
            // `0x` and hexadecimal digits after it.
            T::SqlHexDecode => !(value.has(ZERO) && value.has(X)),
            T::CmdLine => unless(UPPER | SPACE | BACKSLASH | COMMAND),
            // These give another value for (nearly) every value.
            T::Base64Decode
            | T::Base64DecodeExt
            | T::Base64Encode
            | T::HexDecode
            | T::HexEncode
            | T::Length
            | T::Md5
            | T::Sha1
            | T::Sha256
            | T::ParityEven7bit
            | T::ParityOdd7bit
            | T::ParityZero7bit
            | T::UrlEncode => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Buffers, Context, UnicodeMap};
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    /// Applies every transformation to `value`: one that is said to leave
    /// it unchanged must.
    fn check(value: &[u8], map: &UnicodeMap, skipped: &mut [u64]) {
        // Shared by every transformation below: none may depend on what
        // the one before it left there.
        let mut buffers = Buffers::default();
        let classes = Classes::of(value);
        assert_eq!(classes.is_plain(), value.iter().all(u8::is_ascii_alphanumeric));
        for (i, &t) in Transformation::ALL.iter().enumerate() {
            let name = t.name();
            if classes.is_plain() && t.keeps_plain() {
                let mut transformed = value.to_vec();
                t.apply(&mut transformed, &mut buffers, &Context { unicode_map: Some(map) });
                assert!(Classes::of(&transformed).is_plain(), "t:{name} of {value:?} is not plain");
            }
            if !t.leaves_unchanged(classes) {
                continue;
            }
            skipped[i] += 1;
            for context in [Context::default(), Context { unicode_map: Some(map) }] {
                let mut transformed = value.to_vec();
                t.apply(&mut transformed, &mut buffers, &context);
                assert_eq!(transformed, value, "t:{name} changes {value:?}");
            }
        }
    }

    #[test]
    fn a_transformation_said_to_leave_a_value_unchanged_does() {
        let mut map = UnicodeMap::default();
        map.set(0x0391, b'A');
        let mut skipped = vec![0u64; Transformation::ALL.len()];

        // Every value of up to two bytes.
        check(b"", &map, &mut skipped);
        for a in 0..=255u8 {
            check(&[a], &map, &mut skipped);
            for b in 0..=255u8 {
                check(&[a, b], &map, &mut skipped);
            }
        }

        // Every value of three and four bytes over one byte of each kind
        // and what the transformations look for around them.
        let alphabet: Vec<u8> = b"aAxX0159fF%+&\\\0\x80\xa0\xc2 \t\n/*-#<.\"'^,;()>!=:u_~`|$@[]{}?".to_vec();
        for &a in &alphabet {
            for &b in &alphabet {
                for &c in &alphabet {
                    check(&[a, b, c], &map, &mut skipped);
                }
            }
        }
        let fewer: Vec<u8> = b"aX0f%+&\\\0\xc2\xa0 \n/*-#<.'(;>u".to_vec();
        for &a in &fewer {
            for &b in &fewer {
                for &c in &fewer {
                    for &d in &fewer {
                        check(&[a, b, c, d], &map, &mut skipped);
                    }
                }
            }
        }

        // Longer values: pieces the transformations decode, in a random
        // order, with plain text between them.
        let pieces: [&[u8]; 40] = [
            b"abc",
            b"ABC",
            b"123",
            b"0x41",
            b"0X4a",
            b"%41",
            b"%u0391",
            b"%zz",
            b"+",
            b"&lt;",
            b"&#x41;",
            b"&amp",
            b"\\x41",
            b"\\u0041",
            b"\\n",
            b"\\",
            b"\0",
            b"\xc2\xa0",
            b"\xe2\x82\xac",
            b"\xff",
            b" ",
            b"\t\r\n",
            b"/",
            b"/*",
            b"*/",
            b"--",
            b"#",
            b"<!--",
            b"-->",
            b"..",
            b"./",
            b"//",
            b"\"",
            b"'",
            b"^",
            b",",
            b";",
            b"(",
            b"a.b",
            b"_-_",
        ];
        let mut rng = StdRng::seed_from_u64(1);
        let mut value = Vec::new();
        for _ in 0..200_000 {
            value.clear();
            for _ in 0..rng.random_range(1..=6) {
                value.extend_from_slice(pieces[rng.random_range(0..pieces.len())]);
            }
            check(&value, &map, &mut skipped);
        }

        // The test means something: each transformation that can be
        // skipped was, on some value.
        for (i, &t) in Transformation::ALL.iter().enumerate() {
            let name = t.name();
            let never = !t.leaves_unchanged(Classes(0));
            assert_eq!(skipped[i] == 0, never, "t:{name}");
        }
    }

    #[test]
    fn classes() {
        assert_eq!(Classes::of(b""), Classes(0));
        assert_eq!(Classes::of(b"abc19"), Classes(LOWER));
        assert_eq!(Classes::of(b"abc_19"), Classes(LOWER | OTHER));
        assert!(Classes::of(b"aX09").is_plain() && Classes::of(b"").is_plain());
        assert!(
            !Classes::of(b"a b").is_plain() && !Classes::of(b"a_b").is_plain() && !Classes::of(b"a\xe9").is_plain()
        );
        assert_eq!(Classes::of(b"aX"), Classes(LOWER | UPPER | X));
        assert!(Transformation::LowerCase.leaves_unchanged(Classes::of(b"abc_19")));
        assert!(!Transformation::LowerCase.leaves_unchanged(Classes::of(b"aBc")));
        assert!(Transformation::SqlHexDecode.leaves_unchanged(Classes::of(b"x41")));
        assert!(!Transformation::SqlHexDecode.leaves_unchanged(Classes::of(b"0x41")));
        assert!(!Transformation::Length.leaves_unchanged(Classes::of(b"")));
    }
}
