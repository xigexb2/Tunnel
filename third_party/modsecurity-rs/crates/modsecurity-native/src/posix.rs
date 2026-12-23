//! A libc call with no safe equivalent in std: `wordexp`.

#[cfg(unix)]
use std::ffi::{CStr, CString, c_char, c_int};

/// `wordexp_t` of `wordexp(3)`, which the `libc` crate does not declare.
/// (glibc, musl and macOS agree on these three members.)
#[repr(C)]
#[cfg(unix)]
struct WordExpT {
    we_wordc: usize,
    we_wordv: *mut *mut c_char,
    we_offs: usize,
}

/// `WRDE_NOCMD`: no command substitution.
#[cfg(unix)]
const WRDE_NOCMD: c_int = 1 << 2;

#[cfg(unix)]
unsafe extern "C" {
    fn wordexp(words: *const c_char, pwordexp: *mut WordExpT, flags: c_int) -> c_int;
    fn wordfree(pwordexp: *mut WordExpT);
}

/// The words of the shell expansion of `words` (`wordexp(3)`), without
/// command substitution: empty when the expansion fails, asks for a
/// command, or `words` contains a NUL.
#[cfg(unix)]
pub fn word_expansion(words: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(c) = CString::new(words) else {
        return out;
    };
    let mut p = WordExpT { we_wordc: 0, we_wordv: std::ptr::null_mut(), we_offs: 0 };
    // SAFETY: `c` is NUL terminated and `p` is valid; on success wordexp
    // fills `we_wordv` with `we_wordc` NUL terminated strings (followed by
    // a null pointer), which are copied before wordfree releases them.
    unsafe {
        if wordexp(c.as_ptr(), &mut p, WRDE_NOCMD) == 0 {
            for i in 0..p.we_wordc {
                let w = *p.we_wordv.add(i);
                if w.is_null() {
                    break;
                }
                out.push(CStr::from_ptr(w).to_string_lossy().into_owned());
            }
            wordfree(&mut p);
        }
    }
    out
}

#[cfg(not(unix))]
pub fn word_expansion(words: &str) -> Vec<String> {
    if words.contains('\0') || words.contains("$(") {
        return Vec::new();
    }
    let expanded = std::env::vars().fold(words.to_owned(), |value, (key, replacement)| {
        value.replace(&format!("${key}"), &replacement).replace(&format!("${{{key}}}"), &replacement)
    });
    vec![expanded]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn expansion() {
        let dir = std::env::temp_dir().join(format!("msrs-native-posix-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let name = dir.join("f-1").to_str().unwrap().to_string();
        std::fs::write(&name, b"").unwrap();
        let words = word_expansion(&format!("{}/f-*", dir.to_str().unwrap()));
        assert_eq!(words, vec![name.clone()]);
        assert!(word_expansion("$(echo no)").is_empty());
        assert!(word_expansion("a\0b").is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
