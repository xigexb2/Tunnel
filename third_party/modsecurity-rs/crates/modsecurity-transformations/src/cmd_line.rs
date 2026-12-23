//! The `t:cmdLine` transformation: normalises a command line (drops
//! quotes, backslashes and carets, collapses separators into one space,
//! removes a space before `/` or `(`, and lowercases).

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    let old_len = value.len();
    let mut d = 0usize;
    let mut space = false;
    for s in 0..old_len {
        let a = value[s];
        match a {
            // Dropped.
            b'"' | b'\'' | b'\\' | b'^' => {}
            // Separators: a run of them becomes one space.
            b' ' | b',' | b';' | b'\t' | b'\r' | b'\n' => {
                if !space {
                    value[d] = b' ';
                    d += 1;
                    space = true;
                }
            }
            // No space before `/` or `(`.
            b'/' | b'(' => {
                if space {
                    d -= 1;
                }
                space = false;
                value[d] = a;
                d += 1;
            }
            // Anything else is copied, lowercased.
            _ => {
                value[d] = a.to_ascii_lowercase();
                d += 1;
                space = false;
            }
        }
    }
    value.truncate(d);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::CmdLine;

    #[test]
    fn drops_quotes_backslashes_and_carets() {
        assert_eq!(CmdLine.of(b"w\\h\"o\'a^m\\i"), b"whoami");
    }

    #[test]
    fn collapses_separators_into_one_space() {
        assert_eq!(CmdLine.of(b"a ,;\t\r\nb"), b"a b");
        assert_eq!(CmdLine.of(b"  a"), b" a");
        assert_eq!(CmdLine.of(b"a "), b"a ");
    }

    #[test]
    fn removes_a_space_before_slash_or_parenthesis() {
        assert_eq!(CmdLine.of(b"cat /etc/passwd"), b"cat/etc/passwd");
        assert_eq!(CmdLine.of(b"echo (x)"), b"echo(x)");
        assert_eq!(CmdLine.of(b"\"Ca^t\" /etc/pass\'wd"), b"cat/etc/passwd");
    }

    #[test]
    fn lowercases() {
        assert_eq!(CmdLine.of(b"CMD.EXE /C DIR"), b"cmd.exe/c dir");
        assert_eq!(CmdLine.of(b""), b"");
    }
}
