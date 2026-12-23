//! C strings between the library and its C callers: reading the strings
//! they pass, and the strings handed to them, which they release with
//! `free(3)` (as with the C++ library, whose strings come from `strdup`).

use std::ffi::{CStr, CString, c_char};
use std::ptr;

/// The bytes of a C string (empty for NULL).
///
/// # Safety
/// `p` must be null or a NUL terminated string that outlives `'a`.
pub(crate) unsafe fn bytes<'a>(p: *const c_char) -> &'a [u8] {
    if p.is_null() {
        return b"";
    }
    // SAFETY: the C API contract: NUL terminated strings.
    unsafe { CStr::from_ptr(p) }.to_bytes()
}

/// `strdup` for a byte slice: copies `s` up to its first NUL byte into a
/// `malloc`ed, NUL terminated string that C callers release with `free(3)`.
/// Returns null if the allocation fails.
pub(crate) fn strdup(s: &[u8]) -> *mut c_char {
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    // SAFETY: `p` has room for `end + 1` bytes; `end` bytes are copied from
    // `s` (which has at least `end` bytes) and the NUL is written after them.
    unsafe {
        let p = libc::malloc(end + 1).cast::<u8>();
        if p.is_null() {
            return ptr::null_mut();
        }
        ptr::copy_nonoverlapping(s.as_ptr(), p, end);
        *p.add(end) = 0;
        p.cast()
    }
}

/// `s` as a C string, without the NUL bytes it may have.
pub(crate) fn without_nuls(s: &str) -> CString {
    let mut v = Vec::with_capacity(s.len() + 1);
    v.extend(s.bytes().filter(|&c| c != 0));
    CString::new(v).expect("the NUL bytes were removed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings() {
        // SAFETY: a NUL terminated literal, and null.
        unsafe {
            assert_eq!(bytes(c"ab".as_ptr()), b"ab");
            assert_eq!(bytes(ptr::null()), b"");
        }
        let p = strdup(b"ab\0cd");
        // SAFETY: made by `strdup` just above, released once.
        unsafe {
            assert_eq!(CStr::from_ptr(p).to_bytes(), b"ab");
            libc::free(p.cast());
        }
        assert_eq!(without_nuls("a\0b\0").as_bytes(), b"ab");
    }
}
