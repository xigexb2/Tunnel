//! The first HTTP/2 frames of a client, through the function nginx reads a
//! connection with (`c->recv`).
//!
//! nginx reads frames and forgets them, and has no hook for a module there.
//! But it reads them by the function pointer of the connection: [`watch`]
//! puts [`recv`] in its place, which calls the original one and looks at
//! what it read, until the headers of the first request are complete. It
//! must do so after nginx has set the pointer and before it reads:
//!
//! - **without TLS**, when the connection is accepted ([`on_accept`], in the
//!   place of `ngx_http_init_connection`);
//! - **with TLS**, nginx sets the pointer when the handshake is complete,
//!   and reads at once. In between it calls `c->ssl->handler`, if the
//!   handshake had to wait for the client at least once: else it goes on by
//!   itself. It nearly always waits, but not for a client that sends early
//!   data, or that is very fast. So the module has it wait: when OpenSSL is
//!   about to send its first message, [`on_bio`] answers "try again", as a
//!   full socket would, and posts the write event, with which nginx goes on
//!   in the same turn of its event loop. Then `c->ssl->handler` is set, and
//!   the module puts [`after_handshake`] in front of it.

use core::cell::{Cell, RefCell};
use core::ffi::{c_char, c_int, c_long};
use core::{ptr, slice};

use client_fingerprint::Http2Opening;
use nginx_sys::{
    BIO, BIO_CB_WRITE, BIO_FLAGS_RWS, BIO_FLAGS_SHOULD_RETRY, BIO_FLAGS_WRITE, BIO_clear_flags, BIO_get_callback_arg,
    BIO_set_callback_arg, BIO_set_callback_ex, BIO_set_flags, NGX_ERROR, NGX_OK, SSL_get_wbio, SSL_get0_alpn_selected,
    SSL3_RT_HANDSHAKE, ngx_connection_handler_pt, ngx_connection_t, ngx_cycle_t, ngx_http_init_connection, ngx_int_t,
    ngx_io, ngx_listening_t, ngx_post_event, ngx_posted_events, ngx_recv_pt, u_char,
};

use crate::catch_panic;
use crate::client::Client;

/// The HTTP/2 side of a [`Client`].
#[derive(Default)]
pub struct Http2 {
    opening: RefCell<Opening>,
    /// The function [`recv`] stands for.
    recv: Cell<ngx_recv_pt>,
    /// Whether the handshake was made to wait.
    waited: Cell<bool>,
    /// The function [`after_handshake`] stands for.
    handler: Cell<ngx_connection_handler_pt>,
}

enum Opening {
    Reading(Http2Opening),
    /// All was read: the fingerprint, if it is an HTTP/2 connection.
    Read(Option<String>),
}

impl Default for Opening {
    fn default() -> Self {
        Opening::Reading(Http2Opening::new())
    }
}

impl Http2 {
    /// The HTTP/2 fingerprint: of what was read until now, if nginx answers
    /// a request before its headers are complete.
    pub fn fingerprint(&self) -> Option<String> {
        match &*self.opening.borrow() {
            Opening::Reading(opening) => opening.fingerprint(),
            Opening::Read(fingerprint) => fingerprint.clone(),
        }
    }

    /// Reads what the client sent next. False when that was all.
    fn read(&self, bytes: &[u8]) -> bool {
        let mut state = self.opening.borrow_mut();
        let Opening::Reading(opening) = &mut *state else {
            return false;
        };
        let more = opening.read(bytes);
        if !more {
            *state = Opening::Read(opening.fingerprint());
        }
        more
    }
}

// --- Reading --------------------------------------------------------------

/// Has the module see what nginx reads from the connection `c` from now on.
///
/// # Safety
/// `c` must be a valid connection, and `client` its client.
unsafe fn watch(c: *mut ngx_connection_t, client: &Client) {
    // Nothing that was read before belongs to this: a PROXY protocol header
    // before the TLS handshake, say.
    client.http2.opening.take();
    // SAFETY: per the contract.
    unsafe { client.http2.recv.set((*c).recv.replace(recv)) };
}

/// `c->recv` of a watched connection.
unsafe extern "C" fn recv(c: *mut ngx_connection_t, buf: *mut u_char, size: usize) -> isize {
    // SAFETY: nginx calls it with a valid connection and a buffer of `size`
    // bytes, of which the original function says how many it filled.
    unsafe {
        let Some((client, original)) = Client::of(c).and_then(|client| Some((client, client.http2.recv.get()?))) else {
            return NGX_ERROR as isize;
        };
        let read = original(c, buf, size);
        if read > 0 {
            let bytes = slice::from_raw_parts(buf, read as usize);
            if !catch_panic("the HTTP/2 reader", false, || client.http2.read(bytes)) {
                (*c).recv = Some(original);
            }
        }
        read
    }
}

// --- Without TLS ----------------------------------------------------------

/// Puts [`on_accept`] in front of the listening sockets of http.
///
/// # Safety
/// `cycle` must be the cycle nginx initializes the module for.
pub unsafe fn watch_listening(cycle: *mut ngx_cycle_t) {
    // SAFETY: the array has the listening sockets of a valid cycle, whose
    // handlers the http configuration has set.
    unsafe {
        let listening = &(*cycle).listening;
        for i in 0..listening.nelts {
            let ls = &mut *(listening.elts as *mut ngx_listening_t).add(i);
            #[cfg(ngx_feature = "quic")]
            if ls.quic() != 0 {
                continue;
            }
            let http = ngx_http_init_connection as *const () as usize;
            if ls.handler.is_some_and(|handler| handler as usize == http) {
                ls.handler = Some(on_accept);
            }
        }
    }
}

/// `ls->handler` of a socket of http: nginx has a new connection.
unsafe extern "C" fn on_accept(c: *mut ngx_connection_t) {
    // SAFETY: nginx calls it with a valid connection.
    unsafe {
        if is_plain(c) {
            (*c).recv = Some(first_recv);
        } else {
            // From the `pass` directive of stream, after its TLS.
            catch_panic("the accept handler", (), || {
                if let Some(client) = Client::of_or_new(c) {
                    watch(c, client);
                }
            });
        }
        ngx_http_init_connection(c);
    }
}

/// Whether `c` is read without TLS.
///
/// # Safety
/// `c` must be a valid connection.
unsafe fn is_plain(c: *mut ngx_connection_t) -> bool {
    // SAFETY: nginx sets its functions at start.
    unsafe { (*c).recv.map(|recv| recv as usize) == ngx_io.recv.map(|recv| recv as usize) }
}

/// `c->recv` of a connection without TLS, until the client has sent
/// something: the connection is watched only if that can be HTTP/2. (With
/// TLS, nginx looks at the first bytes by itself, and this is not called.)
unsafe extern "C" fn first_recv(c: *mut ngx_connection_t, buf: *mut u_char, size: usize) -> isize {
    // SAFETY: as for `recv`.
    unsafe {
        let Some(original) = ngx_io.recv else {
            return NGX_ERROR as isize;
        };
        let read = original(c, buf, size);
        if read > 0 {
            (*c).recv = Some(original);
            let bytes = slice::from_raw_parts(buf, read as usize);
            catch_panic("the first read", (), || {
                if Http2Opening::may_start_with(bytes)
                    && let Some(client) = Client::of_or_new(c)
                {
                    watch(c, client);
                    if !client.http2.read(bytes) {
                        (*c).recv = Some(original);
                    }
                }
            });
        }
        read
    }
}

// --- With TLS -------------------------------------------------------------

/// Has the connection `c` watched when its TLS handshake is complete, if the
/// client and nginx agree on HTTP/2.
///
/// # Safety
/// `c` must be a valid connection, whose ClientHello OpenSSL is reading, and
/// `client` its client.
pub unsafe fn read_after_handshake(c: *mut ngx_connection_t, client: &Client) {
    // SAFETY: per the contract. The BIO is the socket; QUIC has none (and no
    // HTTP/2). It is freed with the SSL object, before the connection.
    unsafe {
        let bio = SSL_get_wbio((*(*c).ssl).connection);
        // (A second ClientHello, after a HelloRetryRequest that waited.)
        if bio.is_null() || client.http2.waited.get() {
            return;
        }
        BIO_set_callback_arg(bio, c as *mut c_char);
        BIO_set_callback_ex(bio, Some(on_bio));
    }
}

/// The callback of the socket's BIO, from the ClientHello on: called before
/// and after each of its operations. What it returns before one is whether
/// the operation goes on, and, if not, its result.
unsafe extern "C" fn on_bio(
    bio: *mut BIO,
    operation: c_int,
    data: *const c_char,
    len: usize,
    _argi: c_int,
    _argl: c_long,
    result: c_int,
    _processed: *mut usize,
) -> c_long {
    if operation != BIO_CB_WRITE as c_int {
        return result.into();
    }
    // SAFETY: OpenSSL calls it with a valid BIO and `len` bytes to write;
    // the argument is the connection, which lives longer.
    let wait = unsafe {
        let c = BIO_get_callback_arg(bio) as *mut ngx_connection_t;
        let handshake = len > 0 && *data as u32 == SSL3_RT_HANDSHAKE;
        catch_panic("the write callback", false, || on_first_writes(c, bio, handshake))
    };
    if wait { -1 } else { result.into() }
}

/// OpenSSL is about to send something to the client of the connection `c`
/// for the first time (or again, after it was told to wait). Whether it has
/// to wait.
///
/// # Safety
/// `c` must be a valid connection in its TLS handshake, and `bio` its BIO.
unsafe fn on_first_writes(c: *mut ngx_connection_t, bio: *mut BIO, handshake: bool) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let ssl = (*c).ssl;
        let client = Client::of(c);
        // An alert is sent at once: nginx does not try again when the
        // handshake has failed.
        if let Some(client) = client
            && !client.http2.waited.get()
            && handshake
            && is_http2_selected(ssl)
        {
            client.http2.waited.set(true);
            BIO_clear_flags(bio, (BIO_FLAGS_RWS | BIO_FLAGS_SHOULD_RETRY) as c_int);
            BIO_set_flags(bio, (BIO_FLAGS_WRITE | BIO_FLAGS_SHOULD_RETRY) as c_int);
            ngx_post_event((*c).write, &raw mut ngx_posted_events);
            return true;
        }
        BIO_set_callback_ex(bio, None);
        if let Some(client) = client
            && client.http2.waited.get()
            && (*ssl).handler.is_some()
        {
            client.http2.handler.set((*ssl).handler.replace(after_handshake));
        }
        false
    }
}

/// Whether ALPN has selected HTTP/2.
///
/// # Safety
/// `ssl` must be the TLS side of a valid connection.
unsafe fn is_http2_selected(ssl: *mut nginx_sys::ngx_ssl_connection_t) -> bool {
    let (mut protocol, mut len) = (ptr::null(), 0);
    // SAFETY: OpenSSL gives `len` bytes, or none.
    unsafe {
        SSL_get0_alpn_selected((*ssl).connection, &mut protocol, &mut len);
        !protocol.is_null() && slice::from_raw_parts(protocol, len as usize) == b"h2"
    }
}

/// `c->ssl->handler` of a connection that will speak HTTP/2: the handshake
/// is complete, or has failed.
unsafe extern "C" fn after_handshake(c: *mut ngx_connection_t) {
    // SAFETY: nginx calls it with a valid connection that has TLS; it was
    // set by `on_first_writes`, with the original one kept.
    unsafe {
        let ssl = (*c).ssl;
        let Some(client) = Client::of(c) else {
            return;
        };
        let original = client.http2.handler.take();
        (*ssl).handler = original;
        if (*ssl).handshaked() != 0 {
            catch_panic("the handshake handler", (), || watch(c, client));
        }
        if let Some(original) = original {
            original(c);
        }
    }
}

/// `init_module` of the http module.
pub unsafe extern "C" fn init_module(cycle: *mut ngx_cycle_t) -> ngx_int_t {
    // SAFETY: nginx calls it with the new cycle, before it has workers.
    unsafe { watch_listening(cycle) };
    NGX_OK as ngx_int_t
}
