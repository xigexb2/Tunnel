//! The `t:replaceComments` transformation: replaces each `/* */` comment
//! (also an unterminated one) with a single space.

use modsecurity_codec::find::first_of;

/// Transforms `value` in place: the text between comments is moved down
/// in blocks, from one `/*` to the next.
pub fn transform(value: &mut Vec<u8>) {
    let mut written = 0;
    let mut read = 0;
    while let Some(open) = find(value, read, *b"/*") {
        value.copy_within(read..open, written);
        written += open - read;
        value[written] = b' ';
        written += 1;
        match find(value, open + 2, *b"*/") {
            Some(close) => read = close + 2,
            // An unterminated comment becomes a space too.
            None => {
                value.truncate(written);
                return;
            }
        }
    }
    let len = value.len();
    value.copy_within(read..len, written);
    value.truncate(written + len - read);
}

/// The first place at or after `from` where `pair` is.
fn find(value: &[u8], from: usize, [first, second]: [u8; 2]) -> Option<usize> {
    let mut at = from;
    while let Some(found) = first_of(&[first], &value[at..]) {
        at += found;
        if value.get(at + 1) == Some(&second) {
            return Some(at);
        }
        at += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::Transformation::ReplaceComments;
    #[test]
    fn replaces_each_comment_with_a_space() {
        assert_eq!(ReplaceComments.of(b"a/*x*/b"), b"a b");
        assert_eq!(ReplaceComments.of(b"a/**/b/**/c"), b"a b c");
        assert_eq!(ReplaceComments.of(b"/**/"), b" ");
        assert_eq!(ReplaceComments.of(b"a/*x*/"), b"a ");
        assert_eq!(ReplaceComments.of(b"/*x*/bc"), b" bc");
        assert_eq!(ReplaceComments.of(b"/*x*//*y*/"), b"  ");
    }

    #[test]
    fn a_comment_ends_at_its_first_end() {
        assert_eq!(ReplaceComments.of(b"/*a/*b*/c*/d"), b" c*/d");
        assert_eq!(ReplaceComments.of(b"/*a**/b"), b" b");
        // The `*` that opens a comment does not close it.
        assert_eq!(ReplaceComments.of(b"/*/"), b" ");
        assert_eq!(ReplaceComments.of(b"a/*/b*/c"), b"a c");
    }

    #[test]
    fn an_unterminated_comment_becomes_a_space() {
        assert_eq!(ReplaceComments.of(b"a/*xyz"), b"a ");
        assert_eq!(ReplaceComments.of(b"/*"), b" ");
        assert_eq!(ReplaceComments.of(b"a/*x*/b/*y*"), b"a b ");
    }

    #[test]
    fn other_comment_syntaxes_are_kept() {
        assert_eq!(ReplaceComments.of(b"a*/b"), b"a*/b");
        assert_eq!(ReplaceComments.of(b"a<!--x-->b--c#d"), b"a<!--x-->b--c#d");
        assert_eq!(ReplaceComments.of(b"a/b*c//d**"), b"a/b*c//d**");
        assert_eq!(ReplaceComments.of(b"a/"), b"a/");
        assert_eq!(ReplaceComments.of(b""), b"");
    }
}
