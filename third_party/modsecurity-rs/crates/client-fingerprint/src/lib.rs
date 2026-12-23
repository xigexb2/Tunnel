//! Fingerprints of a network client, from the first bytes it sends:
//!
//! - [`ClientHello`]: JA3 and JA4, of the first message of a TLS handshake;
//! - [`Http2Opening`]: the HTTP/2 fingerprint, of the frames before its
//!   first request.
//!
//! A client library or browser sends the same ones on every connection,
//! whatever its `User-Agent` says. The bytes come from anybody: nothing
//! here panics on any of them, and what is kept of them is bounded.

#![forbid(unsafe_code)]

mod http2;
mod tls;

pub use http2::Http2Opening;
pub use tls::{ClientHello, ExtensionOrder, Transport, ja3_hash};

/// Whether `value` is one of the reserved values (GREASE, RFC 8701) that
/// clients mix into their lists at random: no part of a fingerprint.
fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}
