//! The `t:normalisePath` and `t:normalisePathWin` transformations: remove
//! self references, back references and repeated slashes from a path.

/// `t:normalisePath`.
pub fn transform(value: &mut Vec<u8>) {
    normalise(value, false);
}

/// `t:normalisePathWin`: a backslash is a separator too.
pub fn transform_win(value: &mut Vec<u8>) {
    normalise(value, true);
}

/// Normalises a path in place. The path is its segments, between `/` (and
/// `\` with `win`):
/// - an empty segment (a repeated separator) and `.` are removed;
/// - `..` removes the segment before it. In an absolute path it does not
///   go above the root and is dropped; in a relative path a `..` with
///   nothing left to remove is kept (`../a/../../b` is `../../b`). Only a
///   segment that is `..` is one: a name that ends in two dots
///   (`win.ini..`) is a name.
///
/// The result has `/` as its only separator, starts with one when the path
/// did (an absolute path that comes to its root is `/`), and ends with
/// one when the path did and a segment is left.
///
/// `value[..written]` is the result so far and `value[read..]` what is left of
/// the path; `written <= read`, as nothing is ever added.
fn normalise(value: &mut Vec<u8>, win: bool) {
    let is_separator = |byte: u8| byte == b'/' || (win && byte == b'\\');
    let (Some(&first), Some(&last)) = (value.first(), value.last()) else {
        return;
    };
    let absolute = is_separator(first);
    let trailing = is_separator(last);
    let mut written = 0;
    if absolute {
        value[0] = b'/';
        written = 1;
    }
    // Where the segments start, after the slash of the root.
    let root = written;
    let mut segments = 0;
    // The `..` a relative path starts with: they are not removed.
    let mut kept_back_references = 0;
    let mut read = 0;
    while read < value.len() {
        if is_separator(value[read]) {
            read += 1;
            continue;
        }
        let start = read;
        while read < value.len() && !is_separator(value[read]) {
            read += 1;
        }
        match &value[start..read] {
            b"." => continue,
            b".." if segments > kept_back_references => {
                // The last segment goes, with the slash before it.
                segments -= 1;
                written = root + value[root..written].iter().rposition(|&byte| byte == b'/').unwrap_or(0);
                continue;
            }
            b".." if absolute => continue,
            b".." => kept_back_references += 1,
            _ => {}
        }
        if segments > 0 {
            value[written] = b'/';
            written += 1;
        }
        value.copy_within(start..read, written);
        written += read - start;
        segments += 1;
    }
    if trailing && segments > 0 {
        value[written] = b'/';
        written += 1;
    }
    value.truncate(written);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::{NormalisePath, NormalisePathWin};

    #[test]
    fn normalises() {
        assert_eq!(NormalisePath.of(b"/foo/./bar/../baz"), b"/foo/baz");
        assert_eq!(NormalisePath.of(b"//a//b/"), b"/a/b/");
        assert_eq!(NormalisePath.of(b"../../x"), b"../../x");
        assert_eq!(NormalisePath.of(b"/../x"), b"/x");
        assert_eq!(NormalisePathWin.of(b"a\\b\\..\\c"), b"a/c");
        assert_eq!(NormalisePath.of(b"."), b"");
    }

    #[test]
    fn self_references_are_removed() {
        assert_eq!(NormalisePath.of(b"/a/./b"), b"/a/b");
        assert_eq!(NormalisePath.of(b"./a"), b"a");
        assert_eq!(NormalisePath.of(b"/a/."), b"/a");
    }

    #[test]
    fn back_references_do_not_go_above_the_root() {
        assert_eq!(NormalisePath.of(b"/a/b/../c"), b"/a/c");
        // An absolute path that comes to its root is the root.
        assert_eq!(NormalisePath.of(b"/a/.."), b"/");
        assert_eq!(NormalisePath.of(b"/"), b"/");
        assert_eq!(NormalisePath.of(b"/."), b"/");
        assert_eq!(NormalisePathWin.of(b"\\"), b"/");
        assert_eq!(NormalisePathWin.of(b"\\."), b"/");
        assert_eq!(NormalisePathWin.of(b"\\tmp\\.."), b"/");
        assert_eq!(NormalisePathWin.of(b"/tmp\\.."), b"/");
        assert_eq!(NormalisePath.of(b"/admin/x/.."), b"/admin");
        assert_eq!(NormalisePath.of(b"/a/../"), b"/");
        assert_eq!(NormalisePath.of(b"/.."), b"/");
        assert_eq!(NormalisePath.of(b"//."), b"/");
        assert_eq!(NormalisePath.of(b"/../../a"), b"/a");
        // A relative path keeps the back references it cannot follow.
        assert_eq!(NormalisePath.of(b"../dir/../../secret"), b"../../secret");
        assert_eq!(NormalisePath.of(b"a/../b/../secret"), b"secret");
        assert_eq!(NormalisePath.of(b"a/../b/.."), b"");
        assert_eq!(NormalisePath.of(b"a/../.."), b"..");
        assert_eq!(NormalisePath.of(b"a/.."), b"");
        assert_eq!(NormalisePath.of(b"../a/../.."), b"../..");
        assert_eq!(NormalisePathWin.of(b"..\\dir\\..\\..\\file"), b"../../file");
        assert_eq!(NormalisePathWin.of(b"a\\..\\b\\..\\secret\\x"), b"secret/x");
    }

    #[test]
    fn a_trailing_slash_is_kept_only_if_there_was_one() {
        assert_eq!(NormalisePath.of(b"/a/b/"), b"/a/b/");
        assert_eq!(NormalisePath.of(b"/a//"), b"/a/");
        assert_eq!(NormalisePath.of(b"/a/b"), b"/a/b");
    }

    /// Only `..` is a back reference: a name that ends in two dots is a
    /// name, and does not take the segment before it.
    #[test]
    fn a_name_that_ends_in_dots_is_a_name() {
        assert_eq!(NormalisePath.of(b"/etc/passwd.."), b"/etc/passwd..");
        assert_eq!(NormalisePath.of(b"x;cat /etc/passwd #.."), b"x;cat /etc/passwd #..");
        assert_eq!(NormalisePathWin.of(b"C:\\windows\\win.ini.."), b"C:/windows/win.ini..");
        assert_eq!(NormalisePath.of(b"/xa../b"), b"/xa../b");
        assert_eq!(NormalisePath.of(b"/a/.../b"), b"/a/.../b");
        assert_eq!(NormalisePath.of(b"/a/b./c"), b"/a/b./c");
        assert_eq!(NormalisePath.of(b"Thanks.."), b"Thanks..");
        assert_eq!(NormalisePath.of(b"a.."), b"a..");
        assert_eq!(NormalisePath.of(b"/a/b../../c"), b"/a/c");
        assert_eq!(NormalisePathWin.of(b"..\\..\\windows\\win.ini.."), b"../../windows/win.ini..");
        assert_eq!(NormalisePathWin.of(b"\\a\\...\\b"), b"/a/.../b");
    }

    #[test]
    fn every_backslash_is_a_separator_on_windows() {
        assert_eq!(NormalisePathWin.of(b"a\\\\b"), b"a/b");
        // A run of separators of any length is one.
        assert_eq!(NormalisePathWin.of(b"a\\\\\\b"), b"a/b");
        assert_eq!(NormalisePathWin.of(b"a//\\b"), b"a/b");
        assert_eq!(NormalisePathWin.of(b"a\\//b"), b"a/b");
        assert_eq!(NormalisePathWin.of(b"a\\\\\\\\b"), b"a/b");
        assert_eq!(NormalisePathWin.of(b"\\\\\\"), b"/");
        assert_eq!(
            NormalisePathWin.of(b"c:\\\\\\windows\\\\\\system32\\\\\\config\\\\\\sam"),
            b"c:/windows/system32/config/sam"
        );
        assert_eq!(NormalisePathWin.of(b"..\\\\\\..\\\\\\windows"), b"../../windows");
        assert_eq!(NormalisePathWin.of(b"\\a\\\\\\b\\..\\c"), b"/a/c");
    }

    #[test]
    fn backslashes_are_separators_on_windows_only() {
        assert_eq!(NormalisePathWin.of(b"\\a\\.\\b"), b"/a/b");
        assert_eq!(NormalisePathWin.of(b"a\\\\b"), b"a/b");
        assert_eq!(NormalisePath.of(b"a\\..\\b"), b"a\\..\\b");
        assert_eq!(NormalisePathWin.of(b""), b"");
    }

    /// What is left of a path, whatever it was: names between single
    /// slashes, after the `..` that a relative path starts with. A path that
    /// is normalised already is left as it is.
    #[test]
    fn a_normalised_path_has_names_only() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let pieces: [&[u8]; 10] = [b"/", b"\\", b".", b"..", b"a", b"bc", b"/", b".", b"x..", b"..."];
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..200_000 {
            let mut path = Vec::new();
            for _ in 0..rng.random_range(0..12) {
                path.extend_from_slice(pieces[rng.random_range(0..pieces.len())]);
            }
            for t in [NormalisePath, NormalisePathWin] {
                let normalised = t.of(&path);
                let shown = format!("t:{} of {:?}", t.name(), String::from_utf8_lossy(&path));
                let absolute = normalised.starts_with(b"/");
                let inner = normalised.strip_prefix(b"/").unwrap_or(&normalised);
                let inner = inner.strip_suffix(b"/").unwrap_or(inner);
                if !inner.is_empty() {
                    let mut names = inner.split(|&byte| byte == b'/').skip_while(|name| !absolute && name == b"..");
                    assert!(names.all(|name| !matches!(name, b"" | b"." | b"..")), "{shown}");
                }
                assert!(t == NormalisePath || !normalised.contains(&b'\\'), "{shown}");
                assert_eq!(t.of(&normalised), normalised, "{shown}");
            }
        }
    }
}
