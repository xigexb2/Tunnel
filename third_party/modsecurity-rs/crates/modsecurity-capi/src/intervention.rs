//! `ModSecurityIntervention` (`modsecurity/intervention.h`): how the C API
//! exchanges an [`Intervention`]. Its layout is part of the ABI
//! (`#[repr(C)]`) and its `url`/`log` strings are `malloc`ed C strings owned
//! by the caller.

use std::ffi::{c_char, c_int};
use std::ptr;

use crate::cstr;
use engine::Intervention;

/// `ModSecurityIntervention` of the C API.
#[repr(C)]
#[derive(Debug)]
pub struct ModSecurityIntervention {
    pub status: c_int,
    pub pause: c_int,
    pub url: *mut c_char,
    pub log: *mut c_char,
    pub disruptive: c_int,
}

impl Default for ModSecurityIntervention {
    /// A cleaned intervention: status 200, no strings, not disruptive.
    fn default() -> Self {
        ModSecurityIntervention { status: 200, pause: 0, url: ptr::null_mut(), log: ptr::null_mut(), disruptive: 0 }
    }
}

impl ModSecurityIntervention {
    /// Fills the caller's struct for `msc_intervention` with a disruptive
    /// intervention: `log` is always written, `url` only when there is one,
    /// and the caller's `disruptive` field is what the C API returns.
    /// What `url` and `log` held is not released (the struct may come
    /// from C without having been set): as with libmodsecurity, the caller
    /// cleans the struct between two calls.
    pub(crate) fn fill_from(&mut self, it: &Intervention) {
        if let Some(url) = &it.url {
            self.url = cstr::strdup(url);
        }
        self.disruptive = 1;
        self.status = it.status.into();
        self.log = cstr::strdup(it.log.as_bytes());
    }

    /// Fills the caller's struct for a transaction that failed (a call on
    /// it panicked): a disruptive 500, so the request is not let through
    /// unchecked. The `log` is written like `fill_from` writes one.
    pub(crate) fn fill_internal_error(&mut self) {
        self.status = 500;
        self.disruptive = 1;
        self.log = cstr::strdup(b"ModSecurity: internal error: the transaction cannot be inspected further");
    }

    /// Releases the strings and resets the struct to a cleaned intervention.
    ///
    /// # Safety
    /// `url` and `log` are null or `malloc`ed strings not released yet, as
    /// [`Self::fill_from`] and [`cstr::strdup`] make them: the C caller sets these
    /// fields, so only the C API contract makes them so.
    pub(crate) unsafe fn free_and_clean(&mut self) {
        for p in [&mut self.url, &mut self.log] {
            if !p.is_null() {
                // SAFETY: a `malloc`ed string not released yet (the
                // function's contract).
                unsafe { libc::free(p.cast()) };
            }
        }
        *self = ModSecurityIntervention::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::Intervention;
    use std::ffi::CStr;

    #[test]
    fn fill_and_free_c_struct() {
        let mut c = ModSecurityIntervention::default();
        assert!(c.url.is_null() && c.log.is_null());
        assert_eq!((c.status, c.disruptive), (200, 0));

        let it = Intervention { status: 302, url: Some(b"/\xff\x00tail".to_vec()), log: "denied".into() };
        c.fill_from(&it);
        assert_eq!((c.status, c.disruptive), (302, 1));
        // Raw bytes are kept, up to the first NUL byte.
        // SAFETY: filled by `fill_from` above.
        assert_eq!(unsafe { CStr::from_ptr(c.url) }.to_bytes(), b"/\xff");
        // SAFETY: as above.
        assert_eq!(unsafe { CStr::from_ptr(c.log) }.to_bytes(), b"denied");
        // SAFETY: the strings were made by `fill_from`.
        unsafe { c.free_and_clean() };
        assert!(c.url.is_null() && c.log.is_null());
        assert_eq!((c.status, c.disruptive), (200, 0));
    }

    #[test]
    fn fill_keeps_the_caller_url_when_absent() {
        // url is only overwritten when the intervention has one.
        let mut c = ModSecurityIntervention { url: crate::cstr::strdup(b"caller"), ..Default::default() };
        c.fill_from(&Intervention { status: 403, url: None, log: "denied".into() });
        // SAFETY: allocated above.
        assert_eq!(unsafe { CStr::from_ptr(c.url) }.to_bytes(), b"caller");
        // SAFETY: the URL was made by `strdup`, the log is null.
        unsafe { c.free_and_clean() };
    }
}
