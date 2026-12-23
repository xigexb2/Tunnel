//! What a client sends, through the readers of its fingerprints: the first
//! byte of the input is the size of the pieces it comes in, the rest is
//! read as a ClientHello and as the opening of an HTTP/2 connection.
//!
//! Besides not panicking:
//!
//! - a JA4 has its 36 characters, and the two orders of a JA3 the same
//!   numbers;
//! - the HTTP/2 fingerprint does not depend on how the bytes are cut, and
//!   is there whenever the connection is an HTTP/2 one.

use client_fingerprint::{ClientHello, ExtensionOrder, Http2Opening, Transport, ja3_hash};

pub fn run(input: &[u8]) {
    let Some((&size, bytes)) = input.split_first() else { return };
    client_hello(bytes);
    // As it is, and after the parts a fuzzer is slow to find.
    client_hello(&[&b"\x01\0\0\0\x03\x03"[..], &[0; 33], bytes].concat());
    http2(bytes, size);
    http2(&[b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", bytes].concat(), size);
}

fn client_hello(message: &[u8]) {
    let Some(hello) = ClientHello::parse(message) else { return };
    for (transport, letter) in [(Transport::Tcp, 't'), (Transport::Quic, 'q')] {
        let ja4 = hello.ja4(transport);
        assert!(ja4.len() == 36 && ja4.is_ascii() && ja4.starts_with(letter), "{ja4}");
    }
    let (sorted, wire) = (hello.ja3(ExtensionOrder::Sorted), hello.ja3(ExtensionOrder::Wire));
    assert_eq!(sorted.len(), wire.len());
    assert_eq!(sorted.split(',').count(), 5);
    assert_eq!(ja3_hash(&wire).len(), 32);
}

fn http2(bytes: &[u8], size: u8) {
    let mut whole = Http2Opening::new();
    let more = whole.read(bytes);
    let mut cut = Http2Opening::new();
    let cut_more = bytes.chunks(usize::from(size).max(1)).all(|piece| cut.read(piece));
    assert_eq!((more, whole.fingerprint()), (cut_more, cut.fingerprint()));
    if bytes.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        assert!(whole.fingerprint().is_some());
    }
    if whole.fingerprint().is_some() {
        assert!(Http2Opening::may_start_with(bytes));
    }
}
