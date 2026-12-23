//! What the nginx modules of this repository share: the log, panics in a
//! function nginx calls, strings, and Rust values that live in a pool.

use core::ffi::{CStr, c_void};
use core::fmt::Display;
use core::ptr;

use nginx_sys::{
    NGX_LOG_ERR, ngx_cycle, ngx_log_error_core, ngx_log_t, ngx_palloc, ngx_pool_cleanup_add, ngx_pool_t, ngx_str_t,
    ngx_uint_t,
};

/// `s` as nginx sees it through a C string: up to its first NUL byte.
pub fn c_str(s: &[u8]) -> &[u8] {
    s.iter().position(|&c| c == 0).map_or(s, |end| &s[..end])
}

/// The bytes of an `ngx_str_t` (empty for a null one).
pub fn bytes(s: &ngx_str_t) -> &[u8] {
    if s.len == 0 || s.data.is_null() { &[] } else { s.as_bytes() }
}

/// An nginx log (`r->connection->log`), or none.
#[derive(Clone, Copy)]
pub struct Log(*mut ngx_log_t);

// SAFETY: the pointer is only dereferenced on the worker thread that owns
// the request (the engine calls the log callback synchronously from the
// transaction methods the connector invokes); `Send` is only needed because
// the transaction's callback data must be `Send`.
unsafe impl Send for Log {}

impl Log {
    /// The log `log` points to.
    ///
    /// # Safety
    /// `log` must be null, or valid for as long as this value is used.
    pub unsafe fn new(log: *mut ngx_log_t) -> Self {
        Log(log)
    }

    /// Whether messages of `level` are written (the log's level is at least
    /// as verbose).
    pub fn enabled(self, level: ngx_uint_t) -> bool {
        // SAFETY: a valid log, by the contract of `new`.
        !self.0.is_null() && level <= unsafe { (*self.0).log_level }
    }

    /// `ngx_log_error(level, log, 0, "%*s", len, msg)`: logs a byte string
    /// (truncated at the first NUL, like the C string it replaces).
    pub fn error(self, level: ngx_uint_t, msg: &[u8]) {
        if !self.enabled(level) {
            return;
        }
        let msg = c_str(msg);
        // SAFETY: "%*s" takes a length (`size_t`) and a pointer to that
        // many bytes.
        unsafe { ngx_log_error_core(level, self.0, 0, c"%*s".as_ptr(), msg.len(), msg.as_ptr()) };
    }
}

/// Runs `f`, the body of a function nginx calls. A panic in `f` does not
/// unwind into nginx (which aborts the worker process): it is logged on
/// `log`, after `what`, and `on_panic` gives the result instead.
pub fn catch_panic<T>(log: Log, what: impl Display, on_panic: impl FnOnce() -> T, f: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("no message");
            log.error(NGX_LOG_ERR as ngx_uint_t, format!("{what}: {message}").as_bytes());
            on_panic()
        }
    }
}

/// The log of the running cycle (`ngx_cycle->log`), for code that has no
/// request or configuration at hand.
pub fn cycle_log() -> Log {
    // SAFETY: nginx sets ngx_cycle before it loads modules, and the log of a
    // cycle lives as long as the cycle.
    unsafe {
        let cycle = ptr::read_volatile(ptr::addr_of!(ngx_cycle));
        Log::new(if cycle.is_null() { ptr::null_mut() } else { (*cycle).log })
    }
}

/// `ngx_string(s)`, for the names in a module's definition.
pub const fn ngx_string(s: &'static CStr) -> ngx_str_t {
    ngx_str_t { len: s.count_bytes(), data: s.as_ptr() as *mut u8 }
}

/// Moves `value` into memory of `pool`, which drops it when the pool is
/// destroyed. Null when nginx is out of memory (`value` is then dropped
/// here).
///
/// # Safety
/// `pool` must be a valid pool.
pub unsafe fn pool_move<T>(pool: *mut ngx_pool_t, value: T) -> *mut T {
    // ngx_palloc aligns to NGX_ALIGNMENT, the size of a word.
    const { assert!(core::mem::align_of::<T>() <= core::mem::align_of::<usize>()) };
    // SAFETY: the allocation and the cleanup are checked before the value
    // is written; the cleanup drops it once, when the pool is destroyed.
    unsafe {
        let p = ngx_palloc(pool, core::mem::size_of::<T>()) as *mut T;
        let cln = if p.is_null() { ptr::null_mut() } else { ngx_pool_cleanup_add(pool, 0) };
        if cln.is_null() {
            return ptr::null_mut();
        }
        ptr::write(p, value);
        (*cln).handler = Some(pool_drop::<T>);
        (*cln).data = p as *mut c_void;
        p
    }
}

/// The value [`pool_move`] put into `pool` last; null without one.
///
/// # Safety
/// `pool` must be a valid pool, and `T` the only type this module moves
/// into it: a value is known by its cleanup, and the linker may merge the
/// cleanups of two types.
pub unsafe fn pool_value<T>(pool: *mut ngx_pool_t) -> *mut T {
    // SAFETY: the cleanups of a valid pool are a list; one that is ours has
    // the value `pool_move` wrote.
    unsafe {
        let mut cln = (*pool).cleanup;
        while !cln.is_null() {
            if (*cln).handler.is_some_and(|handler| handler as usize == pool_drop::<T> as *const () as usize) {
                return (*cln).data as *mut T;
            }
            cln = (*cln).next;
        }
        ptr::null_mut()
    }
}

/// The pool cleanup of [`pool_move`].
///
/// # Safety
/// `data` must be the value [`pool_move`] wrote, not dropped yet.
unsafe extern "C" fn pool_drop<T>(data: *mut c_void) {
    // SAFETY: per the contract, called once by nginx.
    let drop = || unsafe { ptr::drop_in_place(data as *mut T) };
    catch_panic(cycle_log(), "internal error in a pool cleanup", || (), drop);
}
