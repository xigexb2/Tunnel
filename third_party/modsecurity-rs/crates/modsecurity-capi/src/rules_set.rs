//! The libmodsecurity C API for rule sets (`msc_create_rules_set`, ...).

use crate::catch_panic;
use crate::cstr::{self, strdup};
use engine::{LoadError, Rules, RulesBuilder};
use std::ffi::{c_char, c_int};
use std::sync::{Mutex, OnceLock, PoisonError};

/// The `RulesSet` of the C API. C programs load rules into it, create
/// transactions with it, and may load more once those are gone; the engine
/// loads into a [`RulesBuilder`] and runs [`Rules`]. So this holds the
/// builder until a transaction (or a merge into another set) needs the
/// rules, builds them then, once, and makes a builder of them again when
/// rules are added.
pub struct RulesSet {
    /// The rules being loaded; `None` once they are built.
    builder: Mutex<Option<RulesBuilder>>,
    built: OnceLock<Rules>,
}

impl RulesSet {
    fn new() -> Self {
        RulesSet { builder: Mutex::new(Some(RulesBuilder::new())), built: OnceLock::new() }
    }

    /// The rules, built the first time they are needed after a change.
    /// Transactions of other threads may ask at the same time.
    pub(crate) fn rules(&self) -> &Rules {
        self.built.get_or_init(|| {
            let builder = self.builder.lock().unwrap_or_else(PoisonError::into_inner).take();
            builder.unwrap_or_default().build()
        })
    }

    /// The builder, to load or merge into: the rules built so far become a
    /// builder again (no transaction of the set is alive then: the C API's
    /// contract).
    fn builder(&mut self) -> &mut RulesBuilder {
        let builder = self.builder.get_mut().unwrap_or_else(PoisonError::into_inner);
        if let Some(rules) = self.built.take() {
            *builder = Some(rules.into_builder());
        }
        builder.get_or_insert_with(RulesBuilder::new)
    }

    fn dump(&self) {
        match self.built.get() {
            Some(rules) => rules.dump(),
            None => {
                if let Some(builder) = &*self.builder.lock().unwrap_or_else(PoisonError::into_inner) {
                    builder.dump();
                }
            }
        }
    }
}

/// Where the C caller wants the message of a failed load: `*error`, when
/// `error` is not null. Made from the raw pointer once, at the entry point.
type ErrorOut<'a> = Option<&'a mut *const c_char>;

/// Hands `msg`, without the NUL bytes it may have, to the caller through
/// `error`: a `malloc`ed string, released with `msc_rules_error_cleanup`
/// (or `free(3)`, as with the C++ library).
fn set_error(error: &mut ErrorOut<'_>, msg: &str) {
    if let Some(error) = error {
        **error = strdup(cstr::without_nuls(msg).as_bytes());
    }
}

/// The C API result of a load or merge, `load` (`None` when there is no
/// rule set to load into): the number of rules, or -1, with the parser
/// errors handed to the caller through `error` when there are some. A
/// panic gives -1 and a message too.
fn load(mut error: ErrorOut<'_>, load: impl FnOnce() -> Option<Result<usize, LoadError>>) -> c_int {
    match catch_panic(None, || Some(load())) {
        Some(Some(Ok(n))) => c_int::try_from(n).unwrap_or(c_int::MAX),
        Some(Some(Err(e))) => {
            set_error(&mut error, e.message());
            -1
        }
        Some(None) => -1,
        None => {
            set_error(&mut error, "ModSecurity: internal error while loading the rules\n");
            -1
        }
    }
}

/// A file name as the C caller gave it: any bytes but NUL on unix.
#[cfg(unix)]
fn path(name: &[u8]) -> std::borrow::Cow<'_, std::path::Path> {
    use std::os::unix::ffi::OsStrExt;
    std::borrow::Cow::Borrowed(std::path::Path::new(std::ffi::OsStr::from_bytes(name)))
}

/// A file name as the C caller gave it.
#[cfg(not(unix))]
fn path(name: &[u8]) -> std::borrow::Cow<'_, std::path::Path> {
    std::borrow::Cow::Owned(String::from_utf8_lossy(name).into_owned().into())
}

#[unsafe(no_mangle)]
pub extern "C" fn msc_create_rules_set() -> *mut RulesSet {
    catch_panic(std::ptr::null_mut(), || Box::into_raw(Box::new(RulesSet::new())))
}

/// # Safety
/// `rules` must come from `msc_create_rules_set`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msc_rules_dump(rules: *const RulesSet) {
    catch_panic((), || {
        // SAFETY: `rules` is null or comes from `msc_create_rules_set`
        // (caller contract).
        if let Some(r) = unsafe { rules.as_ref() } {
            r.dump();
        }
    })
}

/// Merging a rule set into itself merges nothing and returns 0.
///
/// # Safety
/// Both pointers must come from `msc_create_rules_set`.
/// No transaction of the rule set that is changed may be alive, and no
/// other thread may use it during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msc_rules_merge(
    rules_dst: *mut RulesSet,
    rules_from: *mut RulesSet,
    error: *mut *const c_char,
) -> c_int {
    // SAFETY: `error` is null or a valid out-pointer (caller contract).
    let error = unsafe { error.as_mut() };
    load(error, || {
        if rules_dst == rules_from && !rules_dst.is_null() {
            return Some(Ok(0));
        }
        // SAFETY: both are null or come from `msc_create_rules_set`, and
        // nothing else uses the destination during the call (caller
        // contract). They are not the same rule set, so the mutable
        // reference to the destination does not alias the source.
        let (Some(dst), Some(from)) = (unsafe { (rules_dst.as_mut(), rules_from.as_ref()) }) else {
            return None;
        };
        let merged = dst.builder().merge(from.rules());
        // A connector merges once the rules of a configuration are
        // complete: the plan is compiled here and not by the first request.
        dst.rules();
        Some(merged)
    })
}

/// # Safety
/// `rules` must come from `msc_create_rules_set`; strings are C strings.
/// No transaction of the rule set that is changed may be alive, and no
/// other thread may use it during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msc_rules_add_remote(
    rules: *mut RulesSet,
    key: *const c_char,
    uri: *const c_char,
    error: *mut *const c_char,
) -> c_int {
    // SAFETY: `error` is null or a valid out-pointer (caller contract).
    let error = unsafe { error.as_mut() };
    load(error, || {
        // SAFETY: `rules` is null or comes from `msc_create_rules_set` and
        // nothing else uses it during the call; the strings are C strings
        // or null (caller contract).
        let (rules, key, uri) = unsafe { (rules.as_mut(), cstr::bytes(key), cstr::bytes(uri)) };
        let r = rules?.builder();
        // The key and the URL are text; the rules downloaded are bytes.
        Some(r.load_remote(&String::from_utf8_lossy(key), &String::from_utf8_lossy(uri)))
    })
}

/// # Safety
/// `rules` must come from `msc_create_rules_set`; `file` is a C string.
/// No transaction of the rule set that is changed may be alive, and no
/// other thread may use it during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msc_rules_add_file(
    rules: *mut RulesSet,
    file: *const c_char,
    error: *mut *const c_char,
) -> c_int {
    // SAFETY: `error` is null or a valid out-pointer (caller contract).
    let error = unsafe { error.as_mut() };
    load(error, || {
        // SAFETY: `rules` is null or comes from `msc_create_rules_set` and
        // nothing else uses it during the call; `file` is a C string or
        // null (caller contract).
        let (rules, file) = unsafe { (rules.as_mut(), cstr::bytes(file)) };
        let r = rules?.builder();
        Some(r.load_file(&path(file)))
    })
}

/// # Safety
/// `rules` must come from `msc_create_rules_set`; `plain_rules` is a C
/// string.
/// No transaction of the rule set that is changed may be alive, and no
/// other thread may use it during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msc_rules_add(
    rules: *mut RulesSet,
    plain_rules: *const c_char,
    error: *mut *const c_char,
) -> c_int {
    // SAFETY: `error` is null or a valid out-pointer (caller contract).
    let error = unsafe { error.as_mut() };
    load(error, || {
        // SAFETY: `rules` is null or comes from `msc_create_rules_set` and
        // nothing else uses it during the call; `plain_rules` is a C string
        // or null (caller contract).
        let (rules, plain_rules) = unsafe { (rules.as_mut(), cstr::bytes(plain_rules)) };
        let r = rules?.builder();
        Some(r.load_bytes(plain_rules, ""))
    })
}

/// # Safety
/// `error` must come from one of the `msc_rules_*` functions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msc_rules_error_cleanup(error: *const c_char) {
    catch_panic((), || {
        // SAFETY: `error` is null or a string `set_error` made with
        // `malloc`, released once (caller contract); free(NULL) does
        // nothing.
        unsafe { libc::free(error.cast_mut().cast()) };
    })
}

/// Returns 1, or 0 when releasing the rules failed.
///
/// # Safety
/// `rules` must come from `msc_create_rules_set` and not be used after.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msc_rules_cleanup(rules: *mut RulesSet) -> c_int {
    catch_panic(0, || {
        if !rules.is_null() {
            // SAFETY: `rules` is the box `msc_create_rules_set` leaked,
            // released once (caller contract).
            drop(unsafe { Box::from_raw(rules) });
        }
        1
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{CStr, CString, c_char};

    /// `msc_rules_add`: the number of rules, or -1 with the error text.
    fn add(rules: *mut RulesSet, text: &str) -> (i32, Option<String>) {
        let text = CString::new(text).unwrap();
        let mut error: *const c_char = std::ptr::null();
        // SAFETY: valid rule set, string and out-pointer.
        let n = unsafe { msc_rules_add(rules, text.as_ptr(), &mut error) };
        let error = (!error.is_null()).then(|| {
            // SAFETY: set by msc_rules_add, released right after.
            let e = unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned();
            // SAFETY: as above.
            unsafe { msc_rules_error_cleanup(error) };
            e
        });
        (n, error)
    }

    /// The error of a load is a `malloc`ed string: a C caller may release
    /// it with `free(3)`, as with the C++ library, or with
    /// `msc_rules_error_cleanup` (null is fine for both).
    #[test]
    fn the_error_is_released_with_free() {
        let rules = msc_create_rules_set();
        let text = CString::new("SecRuleEngine Bogus").unwrap();
        fn free(error: *const c_char) {
            // SAFETY: an error of `msc_rules_add`, or null, released once.
            unsafe { libc::free(error.cast_mut().cast()) }
        }
        fn cleanup(error: *const c_char) {
            // SAFETY: as above.
            unsafe { msc_rules_error_cleanup(error) }
        }
        for release in [free as fn(*const c_char), cleanup] {
            let mut error: *const c_char = std::ptr::null();
            // SAFETY: valid rule set, string and out-pointer.
            assert_eq!(unsafe { msc_rules_add(rules, text.as_ptr(), &mut error) }, -1);
            // SAFETY: set by msc_rules_add.
            assert!(unsafe { CStr::from_ptr(error) }.to_string_lossy().contains("Bogus"));
            release(error);
            release(std::ptr::null());
        }
        // SAFETY: made above, released once.
        unsafe { msc_rules_cleanup(rules) };
    }

    /// A rule set made of Latin-1 bytes (not UTF-8): `@rx \xe9`.
    const LATIN1_RULES: &[u8] = b"SecRuleEngine On\nSecRule ARGS \"@rx \xe9\" \"id:1,phase:1,deny,status:403\"";

    /// Whether `rules` deny a request whose argument is the byte 0xE9.
    fn denies_latin1(rules: *mut RulesSet) -> bool {
        let ms = engine::ModSecurity::new();
        // SAFETY: `rules` is live.
        let mut t = engine::Transaction::new(&ms, unsafe { &*rules }.rules(), None);
        t.process_connection("127.0.0.1", 1, "127.0.0.1", 80);
        t.process_uri(b"/?a=%E9", b"GET", b"1.1");
        t.process_request_headers();
        t.intervention().is_some_and(|it| it.status == 403)
    }

    #[test]
    fn rules_that_are_not_utf8_load() {
        let rules = msc_create_rules_set();
        let text = CString::new(LATIN1_RULES).unwrap();
        let mut error: *const c_char = std::ptr::null();
        // SAFETY: valid rule set, string and out-pointer.
        assert_eq!(unsafe { msc_rules_add(rules, text.as_ptr(), &mut error) }, 1);
        assert!(error.is_null());
        assert!(denies_latin1(rules));
        // SAFETY: created above.
        unsafe { msc_rules_cleanup(rules) };
    }

    #[cfg(unix)]
    #[test]
    fn a_file_of_rules_that_are_not_utf8_at_a_path_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("modsec-capi-latin1-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(std::ffi::OsStr::from_bytes(b"r\xe8gles.conf"));
        std::fs::write(&path, LATIN1_RULES).unwrap();

        let rules = msc_create_rules_set();
        let file = CString::new(path.as_os_str().as_bytes()).unwrap();
        let mut error: *const c_char = std::ptr::null();
        // SAFETY: valid rule set, string and out-pointer.
        let n = unsafe { msc_rules_add_file(rules, file.as_ptr(), &mut error) };
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(n, 1);
        assert!(error.is_null());
        assert!(denies_latin1(rules));
        // SAFETY: created above.
        unsafe { msc_rules_cleanup(rules) };
    }

    #[test]
    fn c_api_load_and_merge() {
        let a = msc_create_rules_set();
        assert_eq!(add(a, "SecRule ARGS \"@rx a\" \"id:1,phase:2,pass\"\nSecAction \"id:2,phase:1,pass\""), (2, None));

        let (n, error) = add(a, "SecRuleEngine Bogus");
        assert_eq!(n, -1);
        let first = error.unwrap();
        assert!(first.starts_with("Rules error. File: <<reference missing or not informed>>. Line: 1."), "{first}");
        // The errors accumulate: the next failure reports both.
        let (n, error) = add(a, "SecRuleEngine Bogus");
        assert_eq!(n, -1);
        assert!(error.unwrap().starts_with(&first));

        // Merging a duplicated id fails, but the properties are merged.
        let b = msc_create_rules_set();
        assert_eq!(add(b, "SecRuleEngine On\nSecRule ARGS \"@rx b\" \"id:1,phase:2,pass\""), (1, None));
        let mut error: *const c_char = std::ptr::null();
        // SAFETY: valid rule sets and out-pointer.
        assert_eq!(unsafe { msc_rules_merge(a, b, &mut error) }, -1);
        // SAFETY: set by msc_rules_merge.
        let e = unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned();
        // SAFETY: as above, released once.
        unsafe { msc_rules_error_cleanup(error) };
        assert!(e.ends_with("Rule id: 1 is duplicated\n"), "{e}");

        // Merging a rule set into itself merges nothing.
        let mut error: *const c_char = std::ptr::null();
        // SAFETY: a valid rule set and out-pointer.
        assert_eq!(unsafe { msc_rules_merge(b, b, &mut error) }, 0);
        assert!(error.is_null());
        // `b`'s SecRuleEngine On reached `a`: its rules intervene (with the
        // engine unset they would only detect).
        assert_eq!(add(a, "SecAction \"id:3,phase:1,deny,status:403\""), (1, None));
        let ms = engine::ModSecurity::new();
        // SAFETY: `a` is live.
        let mut t = engine::Transaction::new(&ms, unsafe { &*a }.rules(), None);
        t.process_connection("127.0.0.1", 1, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        assert_eq!(t.intervention().map(|it| it.status), Some(403));
        drop(t);

        // SAFETY: created above.
        unsafe {
            msc_rules_cleanup(a);
            msc_rules_cleanup(b);
        }
    }

    /// A null `error` gets no message; a null rule set is -1 without one.
    #[test]
    fn null_pointers() {
        let rules = msc_create_rules_set();
        let bogus = CString::new("SecRuleEngine Bogus").unwrap();
        let fine = CString::new("SecAction \"id:1,phase:1,pass\"").unwrap();
        let mut error: *const c_char = std::ptr::null();
        // SAFETY: a valid rule set and strings; a null out-pointer.
        assert_eq!(unsafe { msc_rules_add(rules, bogus.as_ptr(), std::ptr::null_mut()) }, -1);
        // SAFETY: a null rule set, a valid string and out-pointer.
        assert_eq!(unsafe { msc_rules_add(std::ptr::null_mut(), fine.as_ptr(), &mut error) }, -1);
        assert!(error.is_null());
        // SAFETY: as above.
        assert_eq!(unsafe { msc_rules_merge(std::ptr::null_mut(), rules, &mut error) }, -1);
        assert!(error.is_null());
        // SAFETY: created above.
        unsafe { msc_rules_cleanup(rules) };
    }
}
