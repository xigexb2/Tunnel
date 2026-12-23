//! An nginx module that gives the fingerprints of a client as variables:
//! JA3 and JA4 of its TLS ClientHello, and the one of how it opens an
//! HTTP/2 connection. See the README for the variables and directives.
//!
//! nginx and OpenSSL do not keep what a fingerprint is made of, and other
//! modules of this kind patch both. This one sees the bytes when they come:
//!
//! - the ClientHello through OpenSSL's message callback ([`tls`]);
//! - the first HTTP/2 frames through the function nginx reads a connection
//!   with ([`http2`]).
//!
//! Both are off again once they have what they need, so that the requests
//! of a connection cost nothing more. What is known of a client is a
//! [`client::Client`] in the pool of its connection.
//!
//! The reading of what clients send is safe code, in the crate
//! `client-fingerprint`; this one is the part that talks to nginx.

#[cfg(not(ngx_feature = "http_ssl"))]
compile_error!("the fingerprint module needs an nginx built with --with-http_ssl_module");

mod client;
mod conf;
mod http;
#[cfg(ngx_feature = "http_v2")]
mod http2;
#[cfg(ngx_feature = "stream_ssl")]
mod stream;
mod tls;
mod variable;

use core::ffi::c_char;
use core::ptr;

use nginx_sys::ngx_module_t;

/// The number of modules in this library.
const MODULES: usize = if cfg!(ngx_feature = "stream_ssl") { 2 } else { 1 };

// What nginx looks up in a dynamic module.

#[unsafe(no_mangle)]
#[allow(non_upper_case_globals)]
pub static mut ngx_modules: [*const ngx_module_t; MODULES + 1] = [
    &raw const http::ngx_http_ssl_fingerprint_module,
    #[cfg(ngx_feature = "stream_ssl")]
    &raw const stream::ngx_stream_ssl_fingerprint_module,
    ptr::null(),
];

#[unsafe(no_mangle)]
#[allow(non_upper_case_globals)]
pub static mut ngx_module_names: [*const c_char; MODULES + 1] = [
    c"ngx_http_ssl_fingerprint_module".as_ptr(),
    #[cfg(ngx_feature = "stream_ssl")]
    c"ngx_stream_ssl_fingerprint_module".as_ptr(),
    ptr::null(),
];

#[unsafe(no_mangle)]
#[allow(non_upper_case_globals)]
pub static mut ngx_module_order: [*const c_char; 1] = [ptr::null()];

/// [`nginx_common::catch_panic`] for a function of this module, which the
/// log message names.
fn catch_panic<T>(function: &str, on_panic: T, f: impl FnOnce() -> T) -> T {
    let what = format_args!("ssl_fingerprint: internal error in {function}");
    nginx_common::catch_panic(nginx_common::cycle_log(), what, || on_panic, f)
}
