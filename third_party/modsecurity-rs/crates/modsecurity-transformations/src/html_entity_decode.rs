//! The `t:htmlEntityDecode` transformation: decodes numeric and named HTML
//! entities.

use modsecurity_codec::cnum::strtoll;
use modsecurity_codec::in_place;

/// The non-breaking space of ISO 8859-1 (`&nbsp;`).
const NBSP: u8 = 0xa0;

/// The named entities of `t:htmlEntityDecode`: `(name, character)`.
///
/// A name is compared case-insensitively with the whole name in the input
/// (the run of letters and digits after the `&`): `&colonx` is not `:`
/// followed by `x`. The names of [`WITHOUT_SEMICOLON`] are the exception.
///
/// The contents are generated, not hand-curated: a hand-written list drifts
/// from the specification. They come
/// from `tools/gen-html-entities.py` of the original ModSecurity
/// repository, which reads <https://html.spec.whatwg.org/entities.json> and
/// emits a C++ table, translated to the array below. Regenerate the table
/// rather than edit it by hand:
///
/// ```text
/// curl -sSO https://html.spec.whatwg.org/entities.json
/// python3 tools/gen-html-entities.py entities.json
/// ```
///
/// It holds every entity that expands to a single code point in
/// U+0000..U+007F, plus NBSP (U+00A0) and SOFT HYPHEN (U+00AD): 44 entries.
///
/// Case-insensitive matching collapses these distinctions of the
/// specification:
/// - `&GT;` = U+003E wins over `&Gt;` = U+226B;
/// - `&LT;` = U+003C wins over `&Lt;` = U+226A;
/// - `&colon;` = U+003A wins over `&Colon;` = U+2237;
/// - `&verbar;` = U+007C wins over `&Verbar;` = U+2016;
/// - `&vert;` = U+007C wins over `&Vert;` = U+2016.
const NAMED_ENTITIES: &[(&[u8], u8)] = &[
    (b"amp", b'&'),
    (b"apos", b'\''),
    (b"ast", b'*'),
    (b"bsol", b'\\'),
    (b"colon", b':'),
    (b"comma", b','),
    (b"commat", b'@'),
    (b"diacriticalgrave", b'`'),
    (b"dollar", b'$'),
    (b"equals", b'='),
    (b"excl", b'!'),
    (b"grave", b'`'),
    (b"gt", b'>'),
    (b"hat", b'^'),
    (b"lbrace", b'{'),
    (b"lbrack", b'['),
    (b"lcub", b'{'),
    (b"lowbar", b'_'),
    (b"lpar", b'('),
    (b"lsqb", b'['),
    (b"lt", b'<'),
    (b"midast", b'*'),
    (b"nbsp", NBSP),
    (b"newline", b'\n'),
    (b"nonbreakingspace", NBSP),
    (b"num", b'#'),
    (b"percnt", b'%'),
    (b"period", b'.'),
    (b"plus", b'+'),
    (b"quest", b'?'),
    (b"quot", b'"'),
    (b"rbrace", b'}'),
    (b"rbrack", b']'),
    (b"rcub", b'}'),
    (b"rpar", b')'),
    (b"rsqb", b']'),
    (b"semi", b';'),
    (b"shy", 0xAD),
    (b"sol", b'/'),
    (b"tab", b'\t'),
    (b"underbar", b'_'),
    (b"verbar", b'|'),
    (b"vert", b'|'),
    (b"verticalline", b'|'),
];

/// The names the specification also lists without their `;`. An HTML
/// tokenizer takes the longest name it knows, so such an entity ends where
/// its name ends, also in the middle of a run of letters: `&ltimg` is
/// `<img` for a browser, and `&ltest;` is `<est;`.
///
/// The longer names of the specification that start with one of them are
/// not in the table, and are decoded as the prefix (`&ltimes;` is
/// `<imes;`): `&gtcc; &gtcir; &gtdot; &gtlpar; &gtquest; &gtrapprox;
/// &gtrarr; &gtrdot; &gtreqless; &gtreqqless; &gtrless; &gtrsim; &ltcc;
/// &ltcir; &ltdot; &lthree; &ltimes; &ltlarr; &ltquest; &ltri; &ltrie;
/// &ltrif; &ltrpar;`.
const WITHOUT_SEMICOLON: &[&[u8]] = &[b"amp", b"gt", b"lt", b"nbsp", b"quot", b"shy"];

/// The entity that the run of letters and digits `name` is, or that it
/// starts with when the entity is one of [`WITHOUT_SEMICOLON`]: its
/// character and the length of its name.
fn lookup_named_entity(name: &[u8]) -> Option<(u8, usize)> {
    let whole = |(n, _): &&(&[u8], u8)| n.eq_ignore_ascii_case(name);
    // No name of the list starts with another, so at most one is a prefix.
    let prefix = |(n, _): &&(&[u8], u8)| {
        WITHOUT_SEMICOLON.contains(n) && name.get(..n.len()).is_some_and(|start| start.eq_ignore_ascii_case(n))
    };
    let &(n, ch) = NAMED_ENTITIES.iter().find(whole).or_else(|| NAMED_ENTITIES.iter().find(prefix))?;
    Some((ch, n.len()))
}

/// The entity `s` starts with: the byte it decodes to and its length. The
/// `;` that ends an entity is optional. Unknown entities are kept as they
/// are.
fn entity(s: &[u8]) -> Option<(u8, usize)> {
    let (byte, len) = match s {
        [b'&', b'#', b'x' | b'X', digits @ ..] => number(digits, 16).map(|(byte, len)| (byte, 3 + len))?,
        [b'&', b'#', digits @ ..] => number(digits, 10).map(|(byte, len)| (byte, 2 + len))?,
        [b'&', name @ ..] => {
            let run = name.iter().take_while(|c| c.is_ascii_alphanumeric()).count();
            let (byte, len) = lookup_named_entity(&name[..run])?;
            (byte, 1 + len)
        }
        _ => return None,
    };
    Some((byte, if s.get(len) == Some(&b';') { len + 1 } else { len }))
}

/// The number at the start of `s`, in `radix` (10 or 16): the byte it
/// decodes to and its length. The byte is `(unsigned char) strtol(digits,
/// nullptr, radix)`, the low byte of the value, which saturates at
/// LONG_MAX on overflow.
fn number(s: &[u8], radix: u32) -> Option<(u8, usize)> {
    let len = s.iter().take_while(|&&c| char::from(c).is_digit(radix)).count();
    (len > 0).then(|| (strtoll(&s[..len], radix) as u8, len))
}

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    in_place::decode(value, b"&", entity);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Transformation::HtmlEntityDecode;

    #[test]
    fn decodes() {
        assert_eq!(HtmlEntityDecode.of(b"&lt;&#65;&#x42&LT"), b"<AB<");
        assert_eq!(HtmlEntityDecode.of(b"&#;&#x;&"), b"&#;&#x;&");
        assert_eq!(HtmlEntityDecode.of(b"&nbsp;"), vec![NBSP]);
        // strtol saturates at LONG_MAX -> 0xff
        assert_eq!(HtmlEntityDecode.of(b"&#99999999999999999999999;"), vec![0xff]);
        assert_eq!(HtmlEntityDecode.of(b"&#x1ffffffffffffffff;"), vec![0xff]);
        assert_eq!(HtmlEntityDecode.of(b"&#321;"), vec![321u32 as u8]);
    }

    #[test]
    fn named_entities_ignore_case() {
        assert_eq!(HtmlEntityDecode.of(b"&quot;&apos;&amp;&QUOT;&Amp;"), b"\"'&\"&");
        assert_eq!(HtmlEntityDecode.of(b"&lpar;&rpar;&sol;&bsol;"), b"()/\\");
        assert_eq!(HtmlEntityDecode.of(b"&shy;"), b"\xad");
    }

    /// The names of HTML5, with the case of the specification and in
    /// another case; names it does not have are kept.
    #[test]
    fn html5_names() {
        assert_eq!(HtmlEntityDecode.of(b"javascript&colon;alert(1)"), b"javascript:alert(1)");
        assert_eq!(HtmlEntityDecode.of(b"it&apos;s"), b"it's");
        assert_eq!(
            HtmlEntityDecode.of(
                b"&num;&dollar;&percnt;&lpar;&rpar;&ast;&plus;&comma;&period;&sol;&semi;&equals;&quest;&commat;&excl;"
            ),
            b"#$%()*+,./;=?@!"
        );
        assert_eq!(
            HtmlEntityDecode.of(b"&lbrack;&bsol;&rbrack;&lowbar;&grave;&lbrace;&verbar;&rbrace;&Hat;"),
            b"[\\]_`{|}^"
        );
        assert_eq!(
            HtmlEntityDecode.of(b"&lcub;&rcub;&lsqb;&rsqb;&vert;&VerticalLine;&midast;&UnderBar;&DiacriticalGrave;"),
            b"{}[]||*_`"
        );
        assert_eq!(HtmlEntityDecode.of(b"&NewLine;&Tab;&shy;&NonBreakingSpace;"), b"\n\t\xad\xa0");
        assert_eq!(HtmlEntityDecode.of(b"&dollar;&lcub;jndi&colon;ldap&rcub;"), b"${jndi:ldap}");
        assert_eq!(HtmlEntityDecode.of(b"&COLON;&Apos;"), b":'");
        assert_eq!(HtmlEntityDecode.of(b"&caret;&hyphen;&tilde;"), b"&caret;&hyphen;&tilde;");
    }

    /// `&lt`, `&gt`, `&amp`, `&quot`, `&nbsp` and `&shy` end where their
    /// name ends, as for a browser: before a letter or a digit too.
    #[test]
    fn the_entities_without_a_semicolon_end_at_their_name() {
        assert_eq!(
            HtmlEntityDecode.of(b"&ltimg src=&quotx&quotonerror=&QUOTalert(1)&quot&GT"),
            b"<img src=\"x\"onerror=\"alert(1)\">"
        );
        assert_eq!(HtmlEntityDecode.of(b"&ltest;&amped;&gtfoo;"), b"<est;&ed;>foo;");
        assert_eq!(HtmlEntityDecode.of(b"&lt1&nbspa&shyb&amplt;"), b"<1\xa0a\xadb&lt;");
        assert_eq!(HtmlEntityDecode.of(b"&Ltx&QUOTy"), b"<x\"y");
        // A longer name of the specification that starts with one.
        assert_eq!(HtmlEntityDecode.of(b"&lte=10&gte=5&ltimes;"), b"<e=10>e=5<imes;");
        // The other names are whole or not at all, and a name needs all
        // its letters.
        assert_eq!(HtmlEntityDecode.of(b"&colonx&lparx;&l&ltt"), b"&colonx&lparx;&l<t");
    }

    #[test]
    fn the_semicolon_is_optional() {
        assert_eq!(HtmlEntityDecode.of(b"&amp x"), b"& x");
        assert_eq!(HtmlEntityDecode.of(b"&#65abc"), b"Aabc");
        assert_eq!(HtmlEntityDecode.of(b"&#X41;"), b"A");
    }

    #[test]
    fn unknown_or_incomplete_entities_are_kept() {
        assert_eq!(HtmlEntityDecode.of(b"&aposx;"), b"&aposx;");
        assert_eq!(HtmlEntityDecode.of(b"&nosuch;"), b"&nosuch;");
        assert_eq!(HtmlEntityDecode.of(b"&;"), b"&;");
        assert_eq!(HtmlEntityDecode.of(b"a&"), b"a&");
        assert_eq!(HtmlEntityDecode.of(b"&#"), b"&#");
        assert_eq!(HtmlEntityDecode.of(b"&#x"), b"&#x");
        assert_eq!(HtmlEntityDecode.of(b"&#xg;"), b"&#xg;");
        assert_eq!(HtmlEntityDecode.of(b""), b"");
    }
}
