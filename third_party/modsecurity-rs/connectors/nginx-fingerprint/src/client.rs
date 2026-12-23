//! What the module knows of a client, kept in the pool of its connection.

use core::cell::OnceCell;

use client_fingerprint::{ClientHello, ExtensionOrder, Transport, ja3_hash};
use nginx_common::{pool_move, pool_value};
use nginx_sys::ngx_connection_t;

#[derive(Default)]
pub struct Client {
    pub tls: OnceCell<Tls>,
    #[cfg(ngx_feature = "http_v2")]
    pub http2: crate::http2::Http2,
}

impl Client {
    /// The client of the connection `c`, if anything is known of it. For a
    /// request or a QUIC stream, whose connection is not the client's, `c`
    /// may be either.
    ///
    /// # Safety
    /// `c` must be a valid connection, which is not closed while the result
    /// is used.
    pub unsafe fn of<'c>(c: *mut ngx_connection_t) -> Option<&'c Client> {
        // SAFETY: a connection has a pool, and `Client` is the only type
        // this module puts into one. It is changed through cells only.
        unsafe { pool_value::<Client>((*client_connection(c)).pool).as_ref() }
    }

    /// The same, made now if there is none. `None` when nginx is out of
    /// memory.
    ///
    /// # Safety
    /// As [`Client::of`].
    pub unsafe fn of_or_new<'c>(c: *mut ngx_connection_t) -> Option<&'c Client> {
        // SAFETY: as above.
        unsafe { Client::of(c).or_else(|| pool_move((*client_connection(c)).pool, Client::default()).as_ref()) }
    }
}

/// The connection to the client that `c` belongs to: a QUIC stream has a
/// connection of its own. (The one of an HTTP/2 stream is a copy, with the
/// pool of the original.)
///
/// # Safety
/// `c` must be a valid connection.
unsafe fn client_connection(c: *mut ngx_connection_t) -> *mut ngx_connection_t {
    #[cfg(ngx_feature = "quic")]
    // SAFETY: a QUIC stream's connection has the stream, and the stream its
    // parent, which is closed after it.
    unsafe {
        if !(*c).quic.is_null() {
            return (*(*c).quic).parent;
        }
    }
    c
}

/// The ClientHello, and the fingerprints made of it so far: each is made
/// once, by the first variable that needs it.
pub struct Tls {
    hello: ClientHello,
    sorted: Ja3,
    wire: Ja3,
    ja4: OnceCell<String>,
}

#[derive(Default)]
struct Ja3 {
    text: OnceCell<String>,
    hash: OnceCell<String>,
}

impl Tls {
    pub fn new(hello: ClientHello) -> Self {
        Tls { hello, sorted: Ja3::default(), wire: Ja3::default(), ja4: OnceCell::new() }
    }

    pub fn greased(&self) -> bool {
        self.hello.greased()
    }

    pub fn ja3(&self, order: ExtensionOrder) -> &str {
        self.ja3_in(order).text.get_or_init(|| self.hello.ja3(order))
    }

    pub fn ja3_hash(&self, order: ExtensionOrder) -> &str {
        self.ja3_in(order).hash.get_or_init(|| ja3_hash(self.ja3(order)))
    }

    fn ja3_in(&self, order: ExtensionOrder) -> &Ja3 {
        match order {
            ExtensionOrder::Sorted => &self.sorted,
            ExtensionOrder::Wire => &self.wire,
        }
    }

    /// The JA4. A connection has one transport, so it is made once too.
    pub fn ja4(&self, transport: Transport) -> &str {
        self.ja4.get_or_init(|| self.hello.ja4(transport))
    }
}
