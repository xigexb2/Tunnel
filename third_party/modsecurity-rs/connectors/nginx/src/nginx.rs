//! nginx as the handlers see it: [`Request`], the request a handler was
//! called for, and the buffers of a chain.
//!
//! Everything the handlers read from or write to nginx's structures goes
//! through here, so that the handlers themselves are safe code. A
//! [`Request`] is made from the pointer nginx hands to a handler
//! ([`Request::new`], the one `unsafe` step of a handler) and is valid
//! while that handler runs.
//!
//! The methods take `&self` although some change the request: nginx
//! changes it under us anyway (reading the body can run other handlers of
//! this module for the same request), so no Rust reference to the nginx
//! structure is kept, only its address.

use core::ffi::c_void;
use core::marker::PhantomData;
use core::mem::ManuallyDrop;
use core::ops::ControlFlow;
use core::ptr::{self, NonNull};
use std::borrow::Cow;
use std::fs::File;
use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileExt;

use nginx_sys::{
    NGINX_VER, NGINX_VER_BUILD, NGX_DONE, NGX_ERROR, NGX_HTTP_CONNECT, NGX_HTTP_HEAD, NGX_HTTP_NO_CONTENT,
    NGX_HTTP_NOT_MODIFIED, NGX_HTTP_OK, NGX_HTTP_PARTIAL_CONTENT, NGX_HTTP_SATISFY_ALL, NGX_HTTP_SPECIAL_RESPONSE,
    NGX_HTTP_SWITCHING_PROTOCOLS, NGX_HTTP_VERSION_9, NGX_HTTP_VERSION_10, NGX_HTTP_VERSION_11, NGX_HTTP_VERSION_20,
    NGX_HTTP_VERSION_30, NGX_OK, ngx_alloc_chain_link, ngx_buf_t, ngx_cached_http_time, ngx_chain_t,
    ngx_connection_local_sockaddr, ngx_http_clean_header, ngx_http_client_body_handler_pt, ngx_http_complex_value,
    ngx_http_complex_value_t, ngx_http_core_loc_conf_t, ngx_http_core_module, ngx_http_core_run_phases,
    ngx_http_core_srv_conf_t, ngx_http_discard_request_body, ngx_http_filter_finalize_request, ngx_http_max_module,
    ngx_http_read_client_request_body, ngx_http_request_t, ngx_http_special_response_handler, ngx_http_time,
    ngx_http_variable_value_t, ngx_inet_get_port, ngx_int_t, ngx_list_part_t, ngx_list_push, ngx_module_t, ngx_pcalloc,
    ngx_pnalloc, ngx_pool_cleanup_add, ngx_str_t, ngx_table_elt_t, ngx_uint_t,
};

/// `NGX_SOCKADDR_STRLEN` (an expression macro bindgen does not emit):
/// `sizeof("unix:") - 1 + NGX_UNIX_ADDRSTRLEN`, where `NGX_UNIX_ADDRSTRLEN`
/// is the size of `sun_path`.
const NGX_SOCKADDR_STRLEN: usize =
    5 + core::mem::size_of::<nginx_sys::sockaddr_un>() - core::mem::offset_of!(nginx_sys::sockaddr_un, sun_path);

pub use nginx_common::{Log, bytes, c_str, cycle_log, ngx_string, pool_move};

/// Runs `f`, the body of a handler nginx called with `request`. A panic in
/// it does not unwind into nginx ([`nginx_common::catch_panic`]): it is
/// logged as an internal error in `handler`, and `on_panic` gives the
/// result.
pub fn catch_panic<'r, T>(
    request: &mut Request<'r>,
    handler: &str,
    on_panic: impl FnOnce(&mut Request<'r>) -> T,
    f: impl FnOnce(&mut Request<'r>) -> T,
) -> T {
    let what = format_args!("ModSecurity: internal error in {handler}");
    let result = nginx_common::catch_panic(request.log(), what, || None, || Some(f(request)));
    result.unwrap_or_else(|| on_panic(request))
}

/// The numbered captures of a request, as [`Request::captures`] read
/// them: nginx's vector, the offsets it held, and what they are offsets
/// into.
#[cfg(ngx_feature = "pcre")]
struct Captures {
    vector: *mut core::ffi::c_int,
    offsets: Vec<core::ffi::c_int>,
    data: *mut u8,
    realloc: core::ffi::c_uint,
}

/// A buffer of a chain: its data, and whether it is the last of the body.
pub struct Buffer<'c> {
    pub data: &'c [u8],
    pub last: bool,
    /// The buffer is a part of a file that nginx did not read into memory
    /// (it would send it with `sendfile`): `data` is empty, and the buffer
    /// is not.
    pub file_only: bool,
}

/// The buffers of an nginx chain, in order.
pub struct Buffers<'c> {
    chain: *mut ngx_chain_t,
    _chain: PhantomData<&'c ngx_chain_t>,
}

impl<'c> Buffers<'c> {
    /// The buffers of `chain` (none for a null chain).
    ///
    /// # Safety
    /// `chain` must be null or a valid chain, whose buffers stay as they
    /// are for `'c`.
    pub unsafe fn new(chain: *mut ngx_chain_t) -> Self {
        Buffers { chain, _chain: PhantomData }
    }
}

impl<'c> Iterator for Buffers<'c> {
    type Item = Buffer<'c>;

    fn next(&mut self) -> Option<Buffer<'c>> {
        if self.chain.is_null() {
            return None;
        }
        // SAFETY: a valid chain link and buffer, by the contract of `new`;
        // `pos..last` is the data of the buffer.
        unsafe {
            let buf = (*self.chain).buf;
            let data = (*buf).pos;
            let len = (*buf).last.offset_from(data) as usize;
            let data = if len == 0 || data.is_null() { &[][..] } else { core::slice::from_raw_parts(data, len) };
            self.chain = (*self.chain).next;
            let in_memory = (*buf).temporary() != 0 || (*buf).memory() != 0 || (*buf).mmap() != 0;
            let file_only = (*buf).in_file() != 0 && !in_memory && (*buf).file_last > (*buf).file_pos;
            Some(Buffer { data, last: (*buf).last_buf() != 0, file_only })
        }
    }
}

/// Marks every buffer of `chain` as written: a filter that keeps the data
/// for later (in a copy) tells whoever made the buffers that they are free.
///
/// # Safety
/// `chain` must be null or a valid chain, that nothing else reads until it
/// is passed on.
pub unsafe fn consume(mut chain: *mut ngx_chain_t) {
    // SAFETY: valid chain links and buffers, by the contract.
    unsafe {
        while !chain.is_null() {
            let buf = (*chain).buf;
            (*buf).pos = (*buf).last;
            (*buf).file_pos = (*buf).file_last;
            chain = (*chain).next;
        }
    }
}

/// The framing of an HTTP/1.x response ([`Request::http1_framing`]).
pub struct Framing {
    /// The body is sent in chunks (`Transfer-Encoding: chunked`, and no
    /// `Content-Length`).
    pub chunked: bool,
    /// The connection is kept alive after the response.
    pub keepalive: bool,
}

/// Calls `f` with each header of a list.
///
/// # Safety
/// `part` must be the first part of a valid list of `ngx_table_elt_t`.
unsafe fn for_each_header(mut part: *const ngx_list_part_t, mut f: impl FnMut(&ngx_table_elt_t)) {
    // SAFETY: walks nelts elements of each part, following `next`.
    unsafe {
        while !part.is_null() {
            let data = (*part).elts as *const ngx_table_elt_t;
            for i in 0..(*part).nelts {
                f(&*data.add(i));
            }
            part = (*part).next;
        }
    }
}

/// The request a handler of this module was called for.
///
/// Some of what a handler asks of nginx makes nginx call another handler
/// of this module for the same request before it returns: evaluating a
/// string of the configuration reads the variables in it, the next filters
/// read variables too and may end the request, an error page goes through
/// the filters, the phases go on to the next handler. The methods that do
/// so take the request `&mut` (and so do the functions that pass it to
/// the next filter). The context of the request is borrowed from the
/// request (`Ctx::of`), so the compiler refuses such a call while a
/// reference to the context is live: the handler nginx calls takes the
/// context too, and two references to it would be undefined behavior.
pub struct Request<'r> {
    r: NonNull<ngx_http_request_t>,
    _request: PhantomData<&'r ngx_http_request_t>,
}

impl<'r> Request<'r> {
    /// The request `r` points to; `None` for a null pointer.
    ///
    /// # Safety
    /// `r` must be the request nginx called a handler of an HTTP module
    /// with, and `'r` must end before that handler returns. The handler
    /// makes one `Request` for it.
    pub unsafe fn new(r: *mut ngx_http_request_t) -> Option<Self> {
        Some(Request { r: NonNull::new(r)?, _request: PhantomData })
    }

    /// The request, for nginx.
    pub fn as_ptr(&self) -> *mut ngx_http_request_t {
        self.r.as_ptr()
    }

    // --- Module data -----------------------------------------------------

    /// `ngx_http_get_module_loc_conf(r, module)` as a `T`.
    ///
    /// # Safety
    /// `module` must be an HTTP module whose location configuration is a
    /// `T` (or null).
    pub unsafe fn loc_conf<T>(&self, module: *const ngx_module_t) -> Option<&'r T> {
        // SAFETY: loc_conf has an entry for every HTTP module's ctx_index,
        // and configurations outlive the requests served with them.
        unsafe { (*(*self.as_ptr()).loc_conf.add((*module).ctx_index) as *const T).as_ref() }
    }

    /// `ngx_http_get_module_main_conf(r, module)` as a `T`.
    ///
    /// # Safety
    /// `module` must be an HTTP module whose main configuration is a `T`
    /// (or null).
    pub unsafe fn main_conf<T>(&self, module: *const ngx_module_t) -> Option<&'r T> {
        // SAFETY: as for `loc_conf`.
        unsafe { (*(*self.as_ptr()).main_conf.add((*module).ctx_index) as *const T).as_ref() }
    }

    /// `ngx_http_get_module_ctx(r, module)`.
    ///
    /// # Safety
    /// `module` must be an HTTP module.
    pub unsafe fn module_ctx(&self, module: *const ngx_module_t) -> *mut c_void {
        // SAFETY: ctx has an entry for every HTTP module's ctx_index.
        unsafe { *(*self.as_ptr()).ctx.add((*module).ctx_index) }
    }

    /// `ngx_http_set_ctx(r, ctx, module)`.
    ///
    /// # Safety
    /// `module` must be an HTTP module.
    pub unsafe fn set_module_ctx(&self, module: *const ngx_module_t, ctx: *mut c_void) {
        // SAFETY: as for `module_ctx`.
        unsafe { *(*self.as_ptr()).ctx.add((*module).ctx_index) = ctx };
    }

    /// Has `handler` called with `data` when the request's pool is
    /// destroyed; `false` when nginx is out of memory.
    ///
    /// # Safety
    /// `handler` must be sound to call with `data` when the pool is
    /// destroyed, whatever happened to the request before.
    pub unsafe fn add_cleanup(&self, handler: unsafe extern "C" fn(*mut c_void), data: *mut c_void) -> bool {
        // SAFETY: a valid request has a pool; the new cleanup is filled in
        // before nginx can run it.
        unsafe {
            let cln = ngx_pool_cleanup_add((*self.as_ptr()).pool, 0);
            if cln.is_null() {
                return false;
            }
            (*cln).handler = Some(handler);
            (*cln).data = data;
            true
        }
    }

    /// The data of the first cleanup of the request's pool whose handler
    /// is `handler`.
    pub fn cleanup_data(&self, handler: unsafe extern "C" fn(*mut c_void)) -> Option<*mut c_void> {
        // SAFETY: walks the cleanups of the request's pool.
        unsafe {
            let mut cln = (*(*self.as_ptr()).pool).cleanup;
            while !cln.is_null() {
                if (*cln).handler.is_some_and(|h| core::ptr::fn_addr_eq(h, handler)) {
                    return Some((*cln).data);
                }
                cln = (*cln).next;
            }
            None
        }
    }

    /// The value of a complex value (a string with variables) for this
    /// request; `None` when nginx fails to evaluate it.
    ///
    /// # Safety
    /// `value` must be a compiled complex value.
    pub unsafe fn complex_value(&mut self, value: *mut ngx_http_complex_value_t) -> Option<Vec<u8>> {
        let mut s = ngx_str_t::empty();
        #[cfg(ngx_feature = "pcre")]
        let captures = self.captures();
        // SAFETY: a valid request and complex value.
        let rc = unsafe { ngx_http_complex_value(self.as_ptr(), value, &mut s) };
        // The value is copied first: with `$1` in it, it may be a part of
        // what the captures point into.
        let value = (rc == NGX_OK as ngx_int_t).then(|| bytes(&s).to_vec());
        #[cfg(ngx_feature = "pcre")]
        self.set_captures(captures);
        value
    }

    /// The numbered captures of the request (`$1`, `$2`, ...): what the
    /// last regular expression nginx ran for it matched (of its location,
    /// its server name, a `rewrite`, an `if`).
    #[cfg(ngx_feature = "pcre")]
    fn captures(&self) -> Captures {
        // SAFETY: reads of a valid request; nginx has `ncaptures` offsets
        // at `captures` when there are any.
        unsafe {
            let r = self.as_ptr();
            let vector = (*r).captures;
            let offsets = match (*r).ncaptures {
                n if n > 0 && !vector.is_null() => core::slice::from_raw_parts(vector, n).to_vec(),
                _ => Vec::new(),
            };
            Captures { vector, offsets, data: (*r).captures_data, realloc: (*r).realloc_captures() }
        }
    }

    /// Gives the request the captures it had ([`Self::captures`]).
    ///
    /// The request has one set of them, and a variable that runs a regular
    /// expression of its own when it is read (a `map` with regular
    /// expressions) leaves its match there. A value this module reads
    /// (`modsecurity_transaction_id`, `modsecurity_tx_var`) is read when
    /// the transaction starts, between the match of the location and its
    /// use: `proxy_pass http://backend/$1` in `location ~ ^/page/(\w+)$`
    /// would send the capture of the map, which the client chooses with
    /// the header the map reads, and not the page the rules inspected.
    #[cfg(ngx_feature = "pcre")]
    fn set_captures(&mut self, captures: Captures) {
        // SAFETY: writes to a valid request. The vector is the one nginx
        // allocated for the request, of the size every regular expression
        // of the configuration fits in; `offsets` was read from it and is
        // no longer than it. (A regular expression writes its offsets to
        // the vector in place, so the pointer alone would not do.)
        unsafe {
            let r = self.as_ptr();
            if !captures.offsets.is_empty() {
                ptr::copy_nonoverlapping(captures.offsets.as_ptr(), captures.vector, captures.offsets.len());
            }
            (*r).captures = captures.vector;
            (*r).ncaptures = captures.offsets.len();
            (*r).captures_data = captures.data;
            (*r).set_realloc_captures(captures.realloc);
        }
    }

    /// Makes `value`, copied into the request's pool, the value of a
    /// variable nginx asked this module for; false when nginx is out of
    /// memory, or when the value is too long for a variable.
    ///
    /// # Safety
    /// `v` must be the value nginx called a variable handler with, for this
    /// request.
    pub unsafe fn set_variable(&self, v: *mut ngx_http_variable_value_t, value: &[u8]) -> bool {
        // `len` is a bit field of 28 bits.
        let Ok(len) = u32::try_from(value.len()) else {
            return false;
        };
        if len >= 1 << 28 {
            return false;
        }
        // SAFETY: a valid request and variable value; the copy lives in the
        // request's pool, as long as nginx may read the value.
        unsafe {
            let data = ngx_pnalloc((*self.as_ptr()).pool, value.len()) as *mut u8;
            if data.is_null() {
                return false;
            }
            ptr::copy_nonoverlapping(value.as_ptr(), data, value.len());
            let v = &mut *v;
            v.data = data;
            v.set_len(len);
            v.set_valid(1);
            v.set_no_cacheable(0);
            v.set_not_found(0);
        }
        true
    }

    /// Sets the variable value `v` to not found (nginx writes `-` for it
    /// in a log).
    ///
    /// # Safety
    /// `v` must be the value nginx called a variable handler with, for this
    /// request.
    pub unsafe fn set_variable_not_found(&self, v: *mut ngx_http_variable_value_t) {
        // SAFETY: per the contract.
        let v = unsafe { &mut *v };
        v.set_valid(0);
        v.set_no_cacheable(0);
        v.set_not_found(1);
    }

    // --- The connection --------------------------------------------------

    /// The log of the connection.
    pub fn log(&self) -> Log {
        // SAFETY: a request has a connection, whose log outlives it.
        unsafe { Log::new((*(*self.as_ptr()).connection).log) }
    }

    /// The address of the client, as text.
    pub fn client_addr(&self) -> &'r [u8] {
        // SAFETY: a request has a connection, whose address text outlives
        // the request.
        unsafe { bytes(&(*(*self.as_ptr()).connection).addr_text) }
    }

    pub fn client_port(&self) -> u16 {
        // SAFETY: a request has a connection with a socket address.
        unsafe { ngx_inet_get_port((*(*self.as_ptr()).connection).sockaddr) }
    }

    pub fn server_port(&self) -> u16 {
        // SAFETY: a request has a connection with a local socket address.
        unsafe { ngx_inet_get_port((*(*self.as_ptr()).connection).local_sockaddr) }
    }

    /// The local address of the connection, as text; `None` when nginx
    /// cannot tell.
    pub fn server_addr(&self) -> Option<Vec<u8>> {
        let mut addr = [0u8; NGX_SOCKADDR_STRLEN];
        let mut s = ngx_str_t { len: NGX_SOCKADDR_STRLEN, data: addr.as_mut_ptr() };
        // SAFETY: `s` has room for any socket address as text.
        if unsafe { ngx_connection_local_sockaddr((*self.as_ptr()).connection, &mut s, 0) } != NGX_OK as ngx_int_t {
            return None;
        }
        Some(bytes(&s).to_vec())
    }

    // --- The request -----------------------------------------------------

    /// The host of the request: its `Host` header when nginx found a usable
    /// one, or else the `server_name` of the server (`_` in the default
    /// configuration); `None` when both are empty.
    pub fn host_name(&self) -> Option<&'r [u8]> {
        self.host().or_else(|| {
            // SAFETY: the server's configuration outlives the request.
            let server_name = unsafe { bytes(&(*self.core_srv_conf()).server_name) };
            (!server_name.is_empty()).then_some(server_name)
        })
    }

    /// The host nginx chose the virtual server by (`$host`, when the
    /// request names one): the one of the request line when that is an
    /// absolute URI, or else the one of the `Host` header; in lower case,
    /// without the port.
    pub fn host(&self) -> Option<&'r [u8]> {
        // SAFETY: a read of a valid request, whose headers outlive it.
        let host = unsafe { bytes(&(*self.as_ptr()).headers_in.server) };
        (!host.is_empty()).then_some(host)
    }

    /// The HTTP version as ModSecurity takes it (`1.1`).
    pub fn http_version(&self) -> &'r [u8] {
        // SAFETY: reads of a valid request, whose request line outlives it.
        unsafe {
            let r = self.as_ptr();
            // The version as it is in the request line (`HTTP/1.1`; nginx
            // writes `HTTP/2.0` and `HTTP/3.0` there itself): its digits
            // and the dot, without the blanks nginx lets follow them.
            let written = bytes(&(*r).http_protocol).strip_prefix(b"HTTP/").map(|version| {
                let len = version.iter().take_while(|c| c.is_ascii_digit() || **c == b'.').count();
                &version[..len]
            });
            // nginx makes the request of a `post_action` pass an HTTP/0.9
            // one, to send no response: the version is still the one the
            // client used, which is read from the request line as nginx
            // read it. (A transaction that starts in that pass, after a
            // location that did not inspect the request, had
            // `REQUEST_PROTOCOL` as `HTTP/0.9`, and a rule that refuses
            // that version refused every such pass.)
            let number = match written {
                Some(written) if (*r).post_action() != 0 => {
                    let mut parts = written.splitn(2, |&c| c == b'.').map(|digits| {
                        let digits = digits.iter().filter(|c| c.is_ascii_digit());
                        digits.fold(0u32, |n, c| n.saturating_mul(10).saturating_add(u32::from(c - b'0')))
                    });
                    let (major, minor) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
                    major.saturating_mul(1000).saturating_add(minor)
                }
                _ => (*r).http_version as u32,
            };
            match number {
                NGX_HTTP_VERSION_9 => b"0.9",
                NGX_HTTP_VERSION_10 => b"1.0",
                NGX_HTTP_VERSION_11 => b"1.1",
                NGX_HTTP_VERSION_20 => b"2.0",
                _ => written.filter(|written| !written.is_empty()).unwrap_or(b"1.0"),
            }
        }
    }

    /// The request target as the client sent it, in origin form (nginx
    /// keeps what follows the host of `http://host/a?b`). Of a target
    /// without a path, `http://host?a=b`, nginx keeps `?a=b` and serves
    /// `/?a=b`: that is the target given here.
    pub fn request_target(&self) -> Cow<'r, [u8]> {
        // SAFETY: reads of a valid request, whose request line outlives it.
        let (unparsed, without_path) = unsafe {
            let r = self.as_ptr();
            (bytes(&(*r).unparsed_uri), (*r).empty_path_in_uri() != 0)
        };
        if without_path { Cow::Owned([b"/", unparsed].concat()) } else { Cow::Borrowed(unparsed) }
    }

    pub fn method_name(&self) -> &'r [u8] {
        // SAFETY: as above.
        unsafe { bytes(&(*self.as_ptr()).method_name) }
    }

    /// The `:authority` of an HTTP/3 request that has no `Host` header, as
    /// the client sent it (with its port). HTTP/3 clients send `:authority`
    /// in place of `Host`, and nginx keeps it apart from the list of
    /// headers (for HTTP/2 it adds a `Host` header to the list itself).
    pub fn http3_authority_without_host(&self) -> Option<&'r [u8]> {
        if !self.is_http3() {
            return None;
        }
        // SAFETY: reads of a valid request; `host_start..host_end` is the
        // `:authority` in the request's pool, when both are set
        // (`ngx_http_v3_process_pseudo_header`).
        unsafe {
            let r = self.as_ptr();
            if !(*r).headers_in.host.is_null() || (*r).host_start.is_null() || (*r).host_end < (*r).host_start {
                return None;
            }
            let len = (*r).host_end.offset_from((*r).host_start) as usize;
            Some(std::slice::from_raw_parts((*r).host_start, len))
        }
    }

    /// Calls `f` with the name and value of each request header.
    pub fn for_each_header_in(&self, mut f: impl FnMut(&[u8], &[u8])) {
        // SAFETY: the request's list of headers.
        unsafe { for_each_header(&(*self.as_ptr()).headers_in.headers.part, |h| f(bytes(&h.key), bytes(&h.value))) };
    }

    /// Whether the location lets one access module admit the request
    /// (`satisfy any`): the access phase then takes a 401 or 403 of a
    /// handler as that handler's vote, and asks the others.
    pub fn satisfies_any(&self) -> bool {
        // SAFETY: a read of the core configuration of a valid request.
        unsafe { (*self.core_loc_conf()).satisfy != NGX_HTTP_SATISFY_ALL as ngx_uint_t }
    }

    /// Whether the request is a subrequest (of `auth_request`, SSI,
    /// `add_before_body`, ...) rather than the request of the client.
    pub fn is_subrequest(&self) -> bool {
        // SAFETY: a read of a valid request.
        unsafe { (*self.as_ptr()).main != self.as_ptr() }
    }

    /// Whether this is the request again, sent to the location of
    /// `post_action` after its response.
    pub fn post_action(&self) -> bool {
        // SAFETY: a read of a valid request.
        unsafe { (*self.as_ptr()).post_action() != 0 }
    }

    /// Whether nginx is serving an `error_page` for the request.
    pub fn error_page(&self) -> bool {
        // SAFETY: a read of a valid request.
        unsafe { (*self.as_ptr()).error_page() != 0 }
    }

    // --- The request body ------------------------------------------------

    /// Asks nginx for the whole request body, and has `handler` called once
    /// it is read: `ngx_http_read_client_request_body`, whose result this
    /// is. A body that does not fit in memory goes to a file that keeps its
    /// name until the request ends, so that ModSecurity can read it.
    ///
    /// # Safety
    /// The request must be in a phase where its body can be read. nginx
    /// may call `handler` before this returns, and may end the request:
    /// nothing borrowed from the request may be used after the call.
    pub unsafe fn read_body(&mut self, handler: ngx_http_client_body_handler_pt) -> ngx_int_t {
        // SAFETY: a valid request, in a phase where its body can be read.
        unsafe {
            let r = self.as_ptr();
            (*r).set_request_body_in_single_buf(1);
            (*r).set_request_body_in_persistent_file(1);
            if (*r).request_body_in_file_only() == 0 {
                // With `client_body_in_file_only`, nginx has already set
                // whether the file is removed. Otherwise the body goes to a
                // file only when it exceeds `client_body_buffer_size`, and
                // that file is removed when the request ends.
                (*r).set_request_body_in_clean_file(1);
            }
            ngx_http_read_client_request_body(r, handler)
        }
    }

    /// Whether nginx refused the body of the request before the access
    /// phase, and serves an `error_page` for it: an HTTP/1.x request with
    /// a framing nginx does not take (`Content-Length` with
    /// `Transfer-Encoding`, `Transfer-Encoding` on HTTP/1.0, an unknown
    /// `Transfer-Encoding`: 400, 501), or a `TRACE` or `CONNECT` with a
    /// body (405). If so, the length of the body is dropped.
    ///
    /// nginx discards the body of a request it answers itself, and not
    /// that of one it hands to an `error_page`: the location of the page
    /// would read it by the `Content-Length` nginx refused (a chunked body
    /// as it is on the wire, chunk sizes and all), the rules would be
    /// given that, and a proxy would send it on. Without a length nobody
    /// reads it: the connection is closed after the response, and what the
    /// client still sends is read and dropped (a lingering close, in place
    /// of a reset over the unread body).
    pub fn drop_refused_body(&self) -> bool {
        // SAFETY: reads and writes of a valid request, in the access phase.
        unsafe {
            let r = self.as_ptr();
            // HTTP/2 and HTTP/3 frame the body themselves. A body that is
            // read or discarded keeps the length it has.
            if (*r).internal() == 0
                || (*r).http_version as u32 > NGX_HTTP_VERSION_11
                || !(*r).request_body.is_null()
                || (*r).discard_body() != 0
            {
                return false;
            }
            let headers = ptr::addr_of_mut!((*r).headers_in);
            // A `Transfer-Encoding` nginx accepts is `chunked`: the header
            // without the flag is one it refused.
            let framing = !(*headers).transfer_encoding.is_null() && (*headers).chunked() == 0;
            // By the request line: an `error_page` with a URI makes the
            // request a GET.
            let line = bytes(&(*r).request_line);
            let method = ((*headers).content_length_n > 0 || (*headers).chunked() != 0)
                && (line.starts_with(b"TRACE ") || line.starts_with(b"CONNECT "));
            if !framing && !method {
                return false;
            }
            (*headers).content_length = ptr::null_mut();
            (*headers).content_length_n = -1;
            (*headers).set_chunked(0);
            // As nginx when it serves no `error_page`: no `100 Continue`.
            (*r).set_expect_tested(1);
            (*r).set_keepalive(0);
            (*r).set_lingering_close(1);
            true
        }
    }

    /// Drops the body of the request, for the location nginx now sends
    /// the request to: what nginx has read of it is forgotten, and what it
    /// has not read is read and discarded, as nginx does for a request
    /// it answers itself.
    pub fn drop_body(&self) {
        // SAFETY: reads and writes of a valid request, in a phase handler
        // (where nginx's content handlers discard a body too). The
        // buffers and the file of a body that was read stay the pool's.
        unsafe {
            let r = self.as_ptr();
            let body = (*r).request_body;
            if body.is_null() {
                if ngx_http_discard_request_body(r) != NGX_OK as ngx_int_t {
                    (*r).set_keepalive(0);
                }
                return;
            }
            (*body).bufs = ptr::null_mut();
            (*body).temp_file = ptr::null_mut();
            let headers = ptr::addr_of_mut!((*r).headers_in);
            (*headers).content_length = ptr::null_mut();
            (*headers).content_length_n = -1;
            (*headers).set_chunked(0);
        }
    }

    /// Releases the reference `ngx_http_read_client_request_body` took on
    /// the main request (nginx >= 0.8.11).
    ///
    /// # Safety
    /// Once for each call of [`Self::read_body`] that nginx did not answer
    /// with an error (it gives the reference back itself then): a count
    /// that reaches zero too early lets nginx free a request still in use.
    pub unsafe fn release_body_reference(&self) {
        // SAFETY: a request has a main request.
        unsafe {
            let main = (*self.as_ptr()).main;
            (*main).set_count((*main).count() - 1);
        }
    }

    /// Has nginx run the phases of the request when it can write to the
    /// client again.
    pub fn run_phases_on_write(&self) {
        // SAFETY: a write of a valid request.
        unsafe { (*self.as_ptr()).write_event_handler = Some(ngx_http_core_run_phases) };
    }

    /// Runs the phases of the request from where they stopped.
    ///
    /// # Safety
    /// The phases can end the request and destroy its pool: nothing
    /// borrowed from the request may be used after the call.
    pub unsafe fn run_phases(&mut self) {
        // SAFETY: a valid request.
        unsafe { ngx_http_core_run_phases(self.as_ptr()) };
    }

    /// Calls `f` with the request body nginx has read, piece by piece and
    /// in order, until `f` breaks: the part nginx wrote to its temporary
    /// file, then the part it has in memory. (A body that is read whole is
    /// in one or in the other. One whose read failed half way can be in
    /// both: the file has what was written, the memory what came since.)
    ///
    /// The file is read through the descriptor nginx holds, not opened by
    /// its name: a worker that is out of descriptors cannot open it, and a
    /// body that another module had nginx read has a file without a name
    /// (it is unlinked when it is made, unless it was asked to stay). An
    /// error says the file could not be read: the body is then not known.
    pub fn for_each_body_piece<B>(&self, mut f: impl FnMut(&[u8]) -> ControlFlow<B>) -> io::Result<ControlFlow<B>> {
        /// As much of the file as is read at once.
        const PIECE: u64 = 64 * 1024;

        // SAFETY: reads of the request body of a valid request, which nginx
        // keeps for the request; the descriptor of its temporary file is
        // open until the pool of the request is destroyed, unless nginx
        // says it is not.
        unsafe {
            let rb = (*self.as_ptr()).request_body;
            if rb.is_null() {
                return Ok(ControlFlow::Continue(()));
            }
            let temp_file = (*rb).temp_file;
            // `offset` is what nginx has written (`file.offset` moves when
            // the file is read with `ngx_read_file`).
            let written = if temp_file.is_null() { 0 } else { u64::try_from((*temp_file).offset).unwrap_or(0) };
            if written > 0 {
                let fd = (*temp_file).file.fd;
                if fd < 0 {
                    return Err(io::Error::other("nginx has closed the file"));
                }
                // The descriptor is nginx's: it is not closed here.
                let file = ManuallyDrop::new(File::from_raw_fd(fd));
                let mut piece = vec![0; written.min(PIECE) as usize];
                let mut at = 0;
                while at < written {
                    let piece = &mut piece[..(written - at).min(PIECE) as usize];
                    file.read_exact_at(piece, at)?;
                    if let ControlFlow::Break(b) = f(piece) {
                        return Ok(ControlFlow::Break(b));
                    }
                    at += piece.len() as u64;
                }
            }
            // The buffer that stands for the file has no data in memory.
            for buffer in Buffers::new((*rb).bufs) {
                if !buffer.data.is_empty()
                    && let ControlFlow::Break(b) = f(buffer.data)
                {
                    return Ok(ControlFlow::Break(b));
                }
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    // --- The response ----------------------------------------------------

    /// Whether the response header was sent.
    /// Whether a part of the response waits to be written to the client
    /// (`r->connection->buffered`).
    pub fn output_pending(&self) -> bool {
        // SAFETY: reads of a valid request and its connection.
        unsafe { (*(*self.as_ptr()).connection).buffered() != 0 }
    }

    pub fn header_sent(&self) -> bool {
        // SAFETY: a read of a valid request.
        unsafe { (*self.as_ptr()).header_sent() != 0 }
    }

    /// Makes `url` the `Location` header of the response, replacing the
    /// one it has, and gives the header as nginx keeps it; `None` when
    /// nginx is out of memory.
    pub fn set_location(&self, url: &[u8]) -> Option<(&[u8], &[u8])> {
        // SAFETY: a valid request; the header is allocated from its pool,
        // which outlives `self`.
        unsafe {
            let r = self.as_ptr();
            // As `ngx_http_send_error_page` (`ngx_http_special_response.c`)
            // does: `ngx_http_clear_location(r)`, then a new header whose
            // `hash` is 1 (see `ngx_http_core_module.c`).
            if !(*r).headers_out.location.is_null() {
                (*(*r).headers_out.location).hash = 0;
                (*r).headers_out.location = ptr::null_mut();
            }

            let data = ngx_pnalloc((*r).pool, url.len()) as *mut u8;
            let location = ngx_list_push(&mut (*r).headers_out.headers) as *mut ngx_table_elt_t;
            if data.is_null() || location.is_null() {
                return None;
            }
            ptr::copy_nonoverlapping(url.as_ptr(), data, url.len());
            ptr::write_bytes(location, 0, 1);
            (*location).key = ngx_str_t { len: 8, data: c"Location".as_ptr() as *mut u8 };
            (*location).value = ngx_str_t { len: url.len(), data };
            (*r).headers_out.location = location;
            (*(*r).headers_out.location).hash = 1;
            Some(((*location).key.as_bytes(), (*location).value.as_bytes()))
        }
    }

    /// Adds the header `name: value` to the response; false when nginx is
    /// out of memory.
    pub fn add_header_out(&self, name: &'static core::ffi::CStr, value: &[u8]) -> bool {
        // SAFETY: a valid request; the header is allocated from its pool,
        // which outlives `self`, and the name is static.
        unsafe {
            let r = self.as_ptr();
            let data = ngx_pnalloc((*r).pool, value.len()) as *mut u8;
            let header = ngx_list_push(&mut (*r).headers_out.headers) as *mut ngx_table_elt_t;
            if data.is_null() || header.is_null() {
                return false;
            }
            ptr::copy_nonoverlapping(value.as_ptr(), data, value.len());
            ptr::write_bytes(header, 0, 1);
            (*header).hash = 1;
            (*header).key = ngx_str_t { len: name.count_bytes(), data: name.as_ptr() as *mut u8 };
            (*header).value = ngx_str_t { len: value.len(), data };
            true
        }
    }

    /// Sends the head of a response of `status` without a body
    /// (`ngx_http_send_header` with `header_only`), and gives what nginx
    /// answered, for [`Request::finalize`].
    ///
    /// # Safety
    /// The response must be this handler's to send: no head was sent.
    pub unsafe fn send_header_only(&mut self, status: ngx_uint_t) -> ngx_int_t {
        // SAFETY: a valid request whose head was not sent.
        unsafe {
            let r = self.as_ptr();
            (*r).headers_out.status = status;
            (*r).set_header_only(1);
            nginx_sys::ngx_http_send_header(r)
        }
    }

    /// Has nginx close the connection after the response, and say so in
    /// it (`Connection: close` in an HTTP/1.x response).
    pub fn close_after_response(&self) {
        // SAFETY: a write of a valid request.
        unsafe { (*self.as_ptr()).set_keepalive(0) };
    }

    /// Asks nginx to give the body filters the response body in memory:
    /// a file is read, and not left to `sendfile`. As the filters of nginx
    /// that need the same (gzip, xslt, image), for the main request: the
    /// subrequests made from here on (an SSI include, `add_after_body`),
    /// whose output is part of the response, take it over.
    pub fn keep_response_in_memory(&self) {
        // SAFETY: a write of a valid request.
        unsafe { (*self.as_ptr()).set_main_filter_need_in_memory(1) };
    }

    /// Whether the response has a head and no body: a `HEAD` request, a
    /// status that has none (1xx, 204, 304), or a handler that said so.
    pub fn response_has_no_body(&self) -> bool {
        let status = self.response_status();
        // SAFETY: reads of a valid request.
        let (head, header_only) =
            unsafe { ((*self.as_ptr()).method == NGX_HTTP_HEAD as ngx_uint_t, (*self.as_ptr()).header_only() != 0) };
        head || header_only || status < 200 || status == 204 || status == 304
    }

    /// A chain of one buffer for the body filters: `data`, and the end of
    /// the response when `last`. `None` when nginx is out of memory.
    ///
    /// # Safety
    /// `data` must stay where it is, unchanged, until the request is over.
    pub unsafe fn memory_chain(&self, data: &[u8], last: bool) -> Option<*mut ngx_chain_t> {
        // SAFETY: allocations from the pool of a valid request; the buffer
        // is zeroed, which is an empty buffer, before its fields are set.
        unsafe {
            let pool = (*self.as_ptr()).pool;
            let buf = ngx_pcalloc(pool, core::mem::size_of::<ngx_buf_t>()) as *mut ngx_buf_t;
            let link = ngx_alloc_chain_link(pool);
            if buf.is_null() || link.is_null() {
                return None;
            }
            if !data.is_empty() {
                (*buf).pos = data.as_ptr().cast_mut();
                (*buf).last = data.as_ptr().add(data.len()).cast_mut();
                (*buf).start = (*buf).pos;
                (*buf).end = (*buf).last;
                (*buf).set_memory(1);
            }
            if last {
                (*buf).set_last_buf(1);
                (*buf).set_last_in_chain(1);
            } else {
                (*buf).set_flush(1);
            }
            (*link).buf = buf;
            (*link).next = core::ptr::null_mut();
            Some(link)
        }
    }

    /// Has nginx send the response whole, whatever `Range` the client
    /// asked for (for a filter that runs before the range header filter).
    pub fn send_no_ranges(&self) {
        // SAFETY: a write of a valid request.
        unsafe { (*self.as_ptr()).set_allow_ranges(0) };
    }

    /// The status of the response: of the error nginx is answering with,
    /// or else of the response.
    pub fn response_status(&self) -> ngx_uint_t {
        // SAFETY: reads of a valid request.
        unsafe {
            let r = self.as_ptr();
            if (*r).err_status != 0 { (*r).err_status } else { (*r).headers_out.status }
        }
    }

    /// Whether the response goes out over HTTP/2.
    pub fn is_http2(&self) -> bool {
        #[cfg(ngx_feature = "http_v2")]
        {
            // SAFETY: a read of a valid request.
            unsafe { !(*self.as_ptr()).stream.is_null() }
        }
        #[cfg(not(ngx_feature = "http_v2"))]
        {
            false
        }
    }

    /// Whether the response goes out over HTTP/3.
    pub fn is_http3(&self) -> bool {
        // SAFETY: a read of a valid request.
        unsafe { (*self.as_ptr()).http_version as u32 == NGX_HTTP_VERSION_30 }
    }

    /// Calls `f` with the name and value of each response header of the
    /// list of headers that nginx will send (nginx keeps some outside of
    /// it, see the other methods). A relative `Location` is given as the absolute URL nginx
    /// will send ([`Request::absolute_location`]).
    pub fn for_each_header_out(&self, mut f: impl FnMut(&[u8], &[u8])) {
        let absolute = self.absolute_location();
        // SAFETY: the request's list of response headers.
        unsafe {
            let location = (*self.as_ptr()).headers_out.location as *const ngx_table_elt_t;
            for_each_header(&(*self.as_ptr()).headers_out.headers.part, |h| match &absolute {
                // A header another module deleted (`hash` 0) is not sent.
                _ if h.hash == 0 => {}
                Some(url) if ptr::eq(h, location) => f(b"Location", url),
                _ => f(bytes(&h.key), bytes(&h.value)),
            });
        }
    }

    /// The absolute URL nginx will send in place of a relative `Location`
    /// (one that starts with `/`); `None` when the response has no such
    /// header, or `absolute_redirect` is off and it is sent as it is.
    ///
    /// `ngx_http_header_filter` (and the header filters of HTTP/2 and
    /// HTTP/3) writes it after this module's header filter ran: the scheme
    /// of the connection, then the `server_name` of the server with
    /// `server_name_in_redirect`, or else the host of the request, or else
    /// the local address; then the local port with `port_in_redirect`,
    /// unless it is the default one of the scheme.
    fn absolute_location(&self) -> Option<Vec<u8>> {
        // SAFETY: reads of a valid request, of its connection and of its
        // core configurations, which outlive it.
        unsafe {
            let r = self.as_ptr();
            let location = (*r).headers_out.location.as_ref()?;
            let path = bytes(&location.value);
            let clcf = self.core_loc_conf();
            if path.first() != Some(&b'/') || (*clcf).absolute_redirect == 0 {
                return None;
            }

            let local_addr;
            let host: &[u8] = if (*clcf).server_name_in_redirect != 0 {
                bytes(&(*self.core_srv_conf()).server_name)
            } else if (*r).headers_in.server.len > 0 {
                bytes(&(*r).headers_in.server)
            } else {
                local_addr = self.server_addr()?;
                &local_addr
            };

            let tls = self.is_tls();
            let default_port = if tls { 443 } else { 80 };
            let port = Some(self.server_port()).filter(|port| (*clcf).port_in_redirect != 0 && *port != default_port);

            let mut url = Vec::with_capacity(host.len() + path.len() + 16);
            url.extend_from_slice(if tls { b"https://" } else { b"http://" });
            url.extend_from_slice(host);
            if let Some(port) = port {
                url.extend_from_slice(format!(":{port}").as_bytes());
            }
            url.extend_from_slice(path);
            Some(url)
        }
    }

    /// Whether the connection of the request is a TLS one.
    pub fn is_tls(&self) -> bool {
        #[cfg(any(ngx_feature = "ssl", ngx_feature = "compat"))]
        {
            // SAFETY: a request has a connection.
            unsafe { !(*(*self.as_ptr()).connection).ssl.is_null() }
        }
        #[cfg(not(any(ngx_feature = "ssl", ngx_feature = "compat")))]
        {
            false
        }
    }

    fn core_srv_conf(&self) -> *mut ngx_http_core_srv_conf_t {
        // SAFETY: srv_conf has an entry for the core module.
        unsafe {
            *(*self.as_ptr()).srv_conf.add((*ptr::addr_of!(ngx_http_core_module)).ctx_index)
                as *mut ngx_http_core_srv_conf_t
        }
    }

    fn core_loc_conf(&self) -> *mut ngx_http_core_loc_conf_t {
        // SAFETY: loc_conf has an entry for the core module.
        unsafe {
            *(*self.as_ptr()).loc_conf.add((*ptr::addr_of!(ngx_http_core_module)).ctx_index)
                as *mut ngx_http_core_loc_conf_t
        }
    }

    /// The `Server` header nginx writes itself; `None` when the response
    /// has one in its list of headers (a proxied one that is passed on),
    /// which is then the one sent.
    pub fn server_header(&self) -> Option<&'r [u8]> {
        // SAFETY: reads of a valid request and of its core configuration.
        unsafe {
            if !(*self.as_ptr()).headers_out.server.is_null() {
                return None;
            }
            // `server_tokens`: off, on, build.
            Some(match (*self.core_loc_conf()).server_tokens {
                0 => b"nginx",
                1 => NGINX_VER.to_bytes(),
                _ => NGINX_VER_BUILD.to_bytes(),
            })
        }
    }

    /// The `Date` header nginx writes itself; `None` when the response has
    /// one in its list of headers, as for [`Request::server_header`].
    pub fn date_header(&self) -> Option<Vec<u8>> {
        // SAFETY: reads of a valid request; ngx_cached_http_time is
        // maintained by nginx.
        unsafe {
            if !(*self.as_ptr()).headers_out.date.is_null() {
                return None;
            }
            let t: ngx_str_t = ptr::read_volatile(ptr::addr_of!(ngx_cached_http_time));
            Some(bytes(&t).to_vec())
        }
    }

    /// Whether the response is a `204 No Content` from which nginx removes
    /// `Content-Length` and `Content-Type` when it writes the head: one
    /// without a status line of its own, and any over HTTP/2 or HTTP/3.
    fn no_content(&self) -> bool {
        // SAFETY: reads of a valid request.
        unsafe {
            let r = self.as_ptr();
            (*r).headers_out.status == NGX_HTTP_NO_CONTENT as usize
                && ((*r).headers_out.status_line.len == 0 || self.is_http2() || self.is_http3())
        }
    }

    /// The `Content-Length` nginx will send: the length of the response
    /// body when nginx knows it, also when it is 0. A `204 No Content`
    /// response has none (`ngx_http_header_filter` removes it).
    pub fn content_length(&self) -> Option<nginx_sys::off_t> {
        // SAFETY: reads of a valid request.
        unsafe {
            let r = self.as_ptr();
            let n = (*r).headers_out.content_length_n;
            (n >= 0 && !self.no_content()).then_some(n)
        }
    }

    /// The `Content-Type` of the response, when it has one.
    pub fn content_type(&self) -> Option<&'r [u8]> {
        // SAFETY: a read of a valid request, whose headers outlive it.
        unsafe {
            let r = self.as_ptr();
            ((*r).headers_out.content_type.len > 0 && !self.no_content()).then(|| bytes(&(*r).headers_out.content_type))
        }
    }

    /// The `Last-Modified` header nginx writes itself, from the time it
    /// keeps: for a 200, 206 or 304 response, when the list of headers has
    /// none (one there is the one sent).
    pub fn last_modified_header(&self) -> Option<Vec<u8>> {
        // SAFETY: a read of a valid request; ngx_http_time writes at most
        // 29 bytes.
        unsafe {
            let r = self.as_ptr();
            let status = (*r).headers_out.status as u32;
            if (*r).headers_out.last_modified_time == -1
                || !(*r).headers_out.last_modified.is_null()
                || ![NGX_HTTP_OK, NGX_HTTP_PARTIAL_CONTENT, NGX_HTTP_NOT_MODIFIED].contains(&status)
            {
                return None;
            }
            let mut buf = [0u8; 1024];
            let p = ngx_http_time(buf.as_mut_ptr(), (*r).headers_out.last_modified_time);
            let len = p.offset_from(buf.as_ptr()) as usize;
            Some(buf[..len].to_vec())
        }
    }

    /// Whether the response is `101 Switching Protocols`.
    pub fn is_upgrade(&self) -> bool {
        // SAFETY: a read of a valid request.
        unsafe { (*self.as_ptr()).headers_out.status == NGX_HTTP_SWITCHING_PROTOCOLS as usize }
    }

    /// How nginx will end the body of an HTTP/1.x response, and whether it
    /// will keep the connection.
    ///
    /// The filters that decide run after the header filter of this module,
    /// so `r->chunked` and `r->keepalive` do not say it yet. This is the
    /// decision of `ngx_http_chunked_header_filter` (a body of unknown
    /// length, or one with trailers, is sent in chunks to an HTTP/1.1
    /// client unless `chunked_transfer_encoding` is off or the response
    /// opens a CONNECT tunnel; when it cannot be,
    /// the connection is closed to end it) and of `ngx_http_header_filter`
    /// (no keep-alive while nginx shuts down), on the response as it is
    /// here. A filter between this module's and the chunked filter that
    /// removes the length (gzip, when it compresses the response) still
    /// changes the outcome.
    pub fn http1_framing(&self) -> Framing {
        // SAFETY: reads of a valid request and of its core configuration;
        // ngx_terminate and ngx_exiting are flags nginx maintains.
        unsafe {
            let r = self.as_ptr();
            let status = (*r).headers_out.status;
            let unknown_length = (*r).headers_out.content_length_n == -1;
            let mut chunked = (*r).chunked() != 0;
            let mut keepalive = (*r).keepalive() != 0;

            // A successful CONNECT is a tunnel, not a body to chunk (nginx
            // 1.30, where a module can allow the method; otherwise nginx
            // rejects it, with an error status).
            let tunnel = (*r).method == NGX_HTTP_CONNECT as usize && status < NGX_HTTP_SPECIAL_RESPONSE as usize;
            let has_body = status != NGX_HTTP_NOT_MODIFIED as usize
                && status != NGX_HTTP_NO_CONTENT as usize
                && status >= NGX_HTTP_OK as usize
                && (*r).method != NGX_HTTP_HEAD as usize
                && !tunnel;
            if has_body && (unknown_length || (*r).expect_trailers() != 0) {
                if (*r).http_version >= NGX_HTTP_VERSION_11 as usize
                    && (*self.core_loc_conf()).chunked_transfer_encoding != 0
                {
                    chunked = true;
                } else if unknown_length {
                    keepalive = false;
                }
            }

            let stopping = ptr::read_volatile(ptr::addr_of!(nginx_sys::ngx_terminate)) != 0
                || ptr::read_volatile(ptr::addr_of!(nginx_sys::ngx_exiting)) != 0;
            Framing { chunked, keepalive: keepalive && !stopping }
        }
    }

    /// `keepalive_timeout`'s second parameter: the timeout nginx announces
    /// in a `Keep-Alive` header, when it does.
    pub fn keepalive_header_timeout(&self) -> Option<nginx_sys::time_t> {
        // SAFETY: a read of the core configuration.
        let timeout = unsafe { (*self.core_loc_conf()).keepalive_header };
        (timeout != 0).then_some(timeout)
    }

    /// Whether nginx adds `Vary: Accept-Encoding` (`gzip_vary`).
    pub fn gzip_vary(&self) -> bool {
        #[cfg(ngx_feature = "http_gzip")]
        {
            // SAFETY: reads of a valid request and its core configuration.
            unsafe { (*self.as_ptr()).gzip_vary() != 0 && (*self.core_loc_conf()).gzip_vary != 0 }
        }
        #[cfg(not(ngx_feature = "http_gzip"))]
        {
            false
        }
    }

    /// `ngx_http_finalize_request(r, rc)`: ends the request (outside of
    /// the phase handlers, which return `rc` instead).
    ///
    /// # Safety
    /// This can destroy the request's pool: nothing borrowed from the
    /// request may be used after the call.
    pub unsafe fn finalize(&mut self, rc: ngx_int_t) {
        // SAFETY: a valid request.
        unsafe { nginx_sys::ngx_http_finalize_request(self.as_ptr(), rc) }
    }

    /// `ngx_http_filter_finalize_request(r, module, rc)`: ends the request
    /// from a filter, with the response `rc`.
    ///
    /// # Safety
    /// `module` must be the module the filter belongs to.
    pub unsafe fn finalize_from_filter(&mut self, module: *mut ngx_module_t, rc: ngx_int_t) -> ngx_int_t {
        // SAFETY: a valid request, in a filter of `module`.
        unsafe { ngx_http_filter_finalize_request(self.as_ptr(), module, rc) }
    }

    /// As [`Request::finalize_from_filter`] for a redirect: the response
    /// `status` with the `Location` the response has now, and nothing else
    /// of it. (`ngx_http_filter_finalize_request` drops every header of
    /// the response it replaces, the `Location` with them.)
    ///
    /// # Safety
    /// `module` must be the module the filter belongs to.
    pub unsafe fn finalize_redirect_from_filter(&mut self, module: *mut ngx_module_t, status: ngx_int_t) -> ngx_int_t {
        // SAFETY: a valid request, in a filter of `module`; what follows is
        // `ngx_http_filter_finalize_request` with the `Location` put back
        // after the headers are cleared.
        unsafe {
            let r = self.as_ptr();
            let Some(location) = (*r).headers_out.location.as_ref() else {
                return ngx_http_filter_finalize_request(r, module, status);
            };
            let url = bytes(&location.value).to_vec();
            ngx_http_clean_header(r);
            if self.set_location(&url).is_none() {
                return NGX_ERROR as ngx_int_t;
            }
            let own = (*module).ctx_index;
            let ctx = *(*r).ctx.add(own);
            ptr::write_bytes((*r).ctx, 0, ngx_http_max_module);
            *(*r).ctx.add(own) = ctx;
            (*r).set_filter_finalize(1);
            match ngx_http_special_response_handler(r, status) {
                // The response is out: the filter has nothing to pass on.
                rc if rc == NGX_OK as ngx_int_t || rc == NGX_DONE as ngx_int_t => NGX_ERROR as ngx_int_t,
                rc => rc,
            }
        }
    }
}
