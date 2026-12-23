//! The `t:removeCommentsChar` transformation: removes the comment
//! characters `/*`, `*/`, `<!--`, `-->`, `--` and `#`.

/// The comment characters `s` starts with, and their length: `/*`, `*/`,
/// `<!--`, `-->`, `--` and `#`, the longest first.
fn comment(s: &[u8]) -> Option<(Option<u8>, usize)> {
    let len = match s {
        [b'/', b'*', ..] | [b'*', b'/', ..] => 2,
        [b'<', b'!', b'-', b'-', ..] => 4,
        [b'-', b'-', b'>', ..] => 3,
        [b'-', b'-', ..] => 2,
        [b'#', ..] => 1,
        _ => return None,
    };
    Some((None, len))
}

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    modsecurity_codec::in_place::decode_or_drop(value, b"/*<-#", comment);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::RemoveCommentsChar;

    #[test]
    fn removes_the_comment_characters_only() {
        assert_eq!(RemoveCommentsChar.of(b"/*a*/"), b"a");
        assert_eq!(RemoveCommentsChar.of(b"<!--a-->"), b"a");
        assert_eq!(RemoveCommentsChar.of(b"a--b#c"), b"abc");
        assert_eq!(RemoveCommentsChar.of(b"un/**/ion"), b"union");
    }

    #[test]
    fn longest_sequence_first() {
        // `-->` is removed whole, then `--`, leaving `->` of `--->`.
        assert_eq!(RemoveCommentsChar.of(b"--->"), b"->");
        assert_eq!(RemoveCommentsChar.of(b"--->x"), b"->x");
    }

    #[test]
    fn lone_comment_characters_are_kept() {
        assert_eq!(RemoveCommentsChar.of(b"a-b/c*d<!e"), b"a-b/c*d<!e");
        assert_eq!(RemoveCommentsChar.of(b""), b"");
    }
}
