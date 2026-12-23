//! The ClientHello, through OpenSSL's message callback
//! (`SSL_CTX_set_msg_callback`).
//!
//! OpenSSL calls it with each handshake message as it came, before it reads
//! it. Its functions for a ClientHello (`SSL_client_hello_get0_ext`, ...)
//! would do without it, but they do not give the extensions OpenSSL does
//! not know, and browsers send some.

use core::ffi::{c_int, c_void};
use core::slice;

use client_fingerprint::ClientHello;
use nginx_sys::{
    SSL, SSL_CTX, SSL_CTX_set_msg_callback, SSL_get_ex_data, SSL_set_msg_callback, SSL3_MT_CLIENT_HELLO,
    SSL3_MT_FINISHED, SSL3_RT_HANDSHAKE, ngx_connection_t, ngx_ssl_connection_index,
};

use crate::catch_panic;
use crate::client::{Client, Tls};

/// What nginx speaks on the connections of a TLS context.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Http,
    #[cfg(ngx_feature = "stream_ssl")]
    Stream,
}

/// Has the ClientHellos of the connections of `ctx` read. Does nothing for
/// a server without TLS (a null `ctx`).
///
/// # Safety
/// `ctx` must be null or a valid context.
pub unsafe fn read_client_hellos(ctx: *mut SSL_CTX, protocol: Protocol) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: per the contract. A connection takes the callback of the
    // context it is made with, the default server's, and keeps it when the
    // server name selects another one.
    unsafe {
        match protocol {
            Protocol::Http => SSL_CTX_set_msg_callback(ctx, Some(on_http_message)),
            #[cfg(ngx_feature = "stream_ssl")]
            Protocol::Stream => SSL_CTX_set_msg_callback(ctx, Some(on_stream_message)),
        }
    }
}

unsafe extern "C" fn on_http_message(
    sent: c_int,
    _version: c_int,
    content_type: c_int,
    message: *const c_void,
    len: usize,
    ssl: *mut SSL,
    _arg: *mut c_void,
) {
    // SAFETY: what OpenSSL calls the callback with.
    unsafe { on_message(Protocol::Http, sent, content_type, message, len, ssl) }
}

#[cfg(ngx_feature = "stream_ssl")]
unsafe extern "C" fn on_stream_message(
    sent: c_int,
    _version: c_int,
    content_type: c_int,
    message: *const c_void,
    len: usize,
    ssl: *mut SSL,
    _arg: *mut c_void,
) {
    // SAFETY: as above.
    unsafe { on_message(Protocol::Stream, sent, content_type, message, len, ssl) }
}

/// The message callback: OpenSSL has a piece of the protocol in `message`.
///
/// # Safety
/// The arguments must be those of the callback, on a connection of nginx.
unsafe fn on_message(
    protocol: Protocol,
    sent: c_int,
    content_type: c_int,
    message: *const c_void,
    len: usize,
    ssl: *mut SSL,
) {
    if sent != 0 || content_type != SSL3_RT_HANDSHAKE as c_int || len == 0 {
        return;
    }
    // SAFETY: `message` has `len` bytes during the call, and nginx sets the
    // connection of the SSL object when it makes it.
    unsafe {
        let message = slice::from_raw_parts(message as *const u8, len);
        match u32::from(message[0]) {
            SSL3_MT_CLIENT_HELLO => {
                let c = SSL_get_ex_data(ssl, ngx_ssl_connection_index) as *mut ngx_connection_t;
                if !c.is_null() {
                    catch_panic("the ClientHello callback", (), || on_client_hello(protocol, c, message));
                }
            }
            // The last message of a client: the connection has no more use
            // for the callback, which would see each of its records.
            SSL3_MT_FINISHED => SSL_set_msg_callback(ssl, None),
            _ => {}
        }
    }
}

/// # Safety
/// `c` must be a valid connection, in its TLS handshake.
unsafe fn on_client_hello(protocol: Protocol, c: *mut ngx_connection_t, message: &[u8]) {
    let Some(hello) = ClientHello::parse(message) else {
        return;
    };
    // SAFETY: per the contract.
    unsafe {
        let Some(client) = Client::of_or_new(c) else {
            return;
        };
        // A server may ask for a second one (HelloRetryRequest). The first
        // one counts, as it is what the client sends to any server.
        let _ = client.tls.set(Tls::new(hello));
        #[cfg(ngx_feature = "http_v2")]
        if protocol == Protocol::Http {
            crate::http2::read_after_handshake(c, client);
        }
    }
    #[cfg(not(ngx_feature = "http_v2"))]
    let _ = protocol;
}
