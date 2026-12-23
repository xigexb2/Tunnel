//! The libmodsecurity C API for the engine instance.

use crate::catch_panic;
use engine::{ModSecurity, ServerLogEntry, ServerLogFormat};
use std::ffi::{CStr, c_char, c_void};

/// `ModSecLogCb` of the C API.
pub type CModSecLogCb = Option<unsafe extern "C" fn(*mut c_void, *const c_void)>;

/// The `void *logCbData` given to `msc_new_transaction*`.
pub struct CLogData(pub *mut c_void);
// SAFETY: the pointer is opaque to the library and only handed back to
// the connector's callback.
unsafe impl Send for CLogData {}

#[unsafe(no_mangle)]
pub extern "C" fn msc_init() -> *mut ModSecurity {
    catch_panic(std::ptr::null_mut(), || Box::into_raw(Box::new(ModSecurity::new())))
}

/// # Safety
/// `msc` must come from `msc_init`. The returned string lives as long as
/// `msc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msc_who_am_i(msc: *mut ModSecurity) -> *const c_char {
    catch_panic(std::ptr::null(), || {
        // SAFETY: `msc` is null or comes from `msc_init` (caller contract).
        match unsafe { msc.as_ref() } {
            Some(m) => m.who_am_i_c().as_ptr(),
            None => std::ptr::null(),
        }
    })
}

/// # Safety
/// `msc` must come from `msc_init`; `connector` is a C string.
/// No transaction of `msc` may be alive, and no other thread may use `msc`
/// during the call: the function changes the instance transactions read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msc_set_connector_info(msc: *mut ModSecurity, connector: *const c_char) {
    catch_panic((), || {
        if connector.is_null() {
            return;
        }
        // SAFETY: `msc` is null or comes from `msc_init` and nothing else
        // uses it during the call, and `connector` is a C string (caller
        // contract).
        let (m, connector) = unsafe { (msc.as_mut(), CStr::from_ptr(connector)) };
        if let Some(m) = m {
            m.set_connector_information(&connector.to_string_lossy());
        }
    })
}

/// Sets the server log callback; a null one removes it, as in
/// libmodsecurity.
///
/// # Safety
/// `msc` must come from `msc_init`.
/// No transaction of `msc` may be alive, and no other thread may use `msc`
/// during the call: the function changes the instance transactions read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msc_set_log_cb(msc: *mut ModSecurity, cb: CModSecLogCb) {
    catch_panic((), || {
        // SAFETY: `msc` is null or comes from `msc_init`, and nothing else
        // uses it during the call (caller contract).
        let Some(m) = (unsafe { msc.as_mut() }) else {
            return;
        };
        let Some(cb) = cb else {
            m.remove_server_log_cb();
            return;
        };
        m.set_server_log_cb(
            ServerLogFormat::Text,
            Box::new(move |data, entry| {
                let d = data.and_then(|d| d.downcast_ref::<CLogData>()).map(|d| d.0).unwrap_or(std::ptr::null_mut());
                if let ServerLogEntry::Text(s) = entry {
                    let c = crate::cstr::without_nuls(s);
                    // SAFETY: calling the connector's callback with its own data
                    // pointer and a NUL terminated string, as libmodsecurity does.
                    unsafe { cb(d, c.as_ptr() as *const c_void) };
                }
            }),
        );
    })
}

/// # Safety
/// `msc` must come from `msc_init` and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msc_cleanup(msc: *mut ModSecurity) {
    catch_panic((), || {
        if !msc.is_null() {
            // SAFETY: `msc` is the box `msc_init` leaked, released once
            // (caller contract).
            drop(unsafe { Box::from_raw(msc) });
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules_set::{msc_create_rules_set, msc_rules_add, msc_rules_cleanup};
    use crate::transaction::{
        msc_new_transaction, msc_process_request_headers, msc_process_uri, msc_transaction_cleanup,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    static LOGGED: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn count_log_entries(_data: *mut c_void, _entry: *const c_void) {
        LOGGED.fetch_add(1, Ordering::Relaxed);
    }

    /// A null callback removes the one set before: the rule messages no
    /// longer reach it. (It was ignored, and the old callback kept.)
    #[test]
    fn a_null_log_callback_removes_the_callback() {
        // SAFETY: valid pointers and C strings; what is created is released.
        unsafe {
            let ms = msc_init();
            let rules = msc_create_rules_set();
            let mut error = std::ptr::null();
            let text = c"SecRuleEngine On\nSecAction \"id:1,phase:1,pass,log,msg:'logged'\"\n";
            assert_eq!(msc_rules_add(rules, text.as_ptr(), &mut error), 1);
            let run = || {
                let t = msc_new_transaction(ms, rules, std::ptr::null_mut());
                msc_process_uri(t, c"/".as_ptr(), c"GET".as_ptr(), c"1.1".as_ptr());
                msc_process_request_headers(t);
                msc_transaction_cleanup(t);
            };
            msc_set_log_cb(ms, Some(count_log_entries));
            run();
            assert_eq!(LOGGED.load(Ordering::Relaxed), 1);
            msc_set_log_cb(ms, None);
            run();
            assert_eq!(LOGGED.load(Ordering::Relaxed), 1);
            msc_rules_cleanup(rules);
            msc_cleanup(ms);
        }
    }

    #[test]
    fn who_am_i_belongs_to_the_instance() {
        let a = msc_init();
        let b = msc_init();
        // SAFETY: `a` and `b` come from `msc_init` and are freed once below.
        unsafe {
            let (sa, sb) = (msc_who_am_i(a), msc_who_am_i(b));
            assert_ne!(sa, sb);
            assert_eq!(msc_who_am_i(a), sa);
            assert!(CStr::from_ptr(sa).to_str().unwrap().starts_with("ModSecurity v3."));
            assert_eq!(CStr::from_ptr(sa), CStr::from_ptr(sb));
            assert!(msc_who_am_i(std::ptr::null_mut()).is_null());
            msc_cleanup(a);
            msc_cleanup(b);
        }
    }
}
