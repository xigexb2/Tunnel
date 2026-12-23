//! The HTTP/2 fingerprint: how a client opens its connection.

use std::fmt::Write;

use crate::is_grease;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The settings kept. Clients send about six.
const MAX_SETTINGS: usize = 32;
/// The bytes kept of the header block of the first request: the pseudo
/// headers come first.
const MAX_BLOCK: usize = 64 * 1024;

/// The type of a frame (RFC 9113, section 6).
mod kind {
    pub const HEADERS: u8 = 1;
    pub const SETTINGS: u8 = 4;
    pub const WINDOW_UPDATE: u8 = 8;
    pub const CONTINUATION: u8 = 9;
}

/// The flags of a frame.
mod flag {
    pub const ACK: u8 = 0x1;
    pub const END_HEADERS: u8 = 0x4;
    pub const PADDED: u8 = 0x8;
    pub const PRIORITY: u8 = 0x20;
}

/// Reads what a client sends on a connection, up to the end of the headers
/// of its first request, and keeps what the fingerprint is made of.
///
/// The bytes are read as they come, in pieces of any size. The fingerprint
/// is there at any time, of what was read until then: a server may refuse a
/// request before all of it has arrived.
#[derive(Debug, Default)]
pub struct Http2Opening {
    next: Next,
    /// The first bytes of what `next` is, until all of it is there.
    partial: Vec<u8>,
    settings: Vec<(u16, u32)>,
    window_update: u32,
    priority: Option<Priority>,
    /// The header block of the first request.
    block: Vec<u8>,
}

/// What the next bytes are.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
enum Next {
    /// The connection preface, maybe after a PROXY protocol header.
    #[default]
    Preface,
    FrameHeader,
    /// The settings of a SETTINGS frame, of which `left` bytes are to come.
    Settings {
        left: usize,
    },
    /// The payload of a WINDOW_UPDATE frame.
    WindowUpdate,
    /// The fields of a HEADERS frame before its header block.
    HeadersStart {
        stream: u32,
        flags: u8,
        len: usize,
    },
    /// A piece of the header block, and after it the padding of its frame.
    Block {
        left: usize,
        padding: usize,
        last: bool,
    },
    /// Nothing the fingerprint has.
    Skip {
        left: usize,
    },
    /// The header block is complete.
    End,
    /// This is no HTTP/2 connection.
    NotHttp2,
}

/// The priority a HEADERS frame gives its stream.
#[derive(Debug)]
struct Priority {
    stream: u32,
    exclusive: bool,
    depends_on: u32,
    weight: u8,
}

impl Http2Opening {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a connection that starts with `bytes` can be an HTTP/2 one.
    /// A cheap answer, for a server that has other clients too.
    pub fn may_start_with(bytes: &[u8]) -> bool {
        start(bytes) != Start::NotHttp2
    }

    /// Reads the next bytes the client sent. False when there is nothing
    /// more to learn from the connection.
    pub fn read(&mut self, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() && !matches!(self.next, Next::End | Next::NotHttp2) {
            bytes = self.step(bytes);
        }
        !matches!(self.next, Next::End | Next::NotHttp2)
    }

    /// Reads what is next from `bytes`, and gives the rest.
    fn step<'b>(&mut self, bytes: &'b [u8]) -> &'b [u8] {
        match self.next {
            Next::Preface => self.read_preface(bytes),
            Next::FrameHeader => self.collect(bytes, 9, Self::read_frame_header),
            Next::Settings { left } if left >= 6 => self.collect(bytes, 6, |opening, setting| {
                let id = u16::from_be_bytes([setting[0], setting[1]]);
                if !is_grease(id) && opening.settings.len() < MAX_SETTINGS {
                    opening.settings.push((id, be32(&setting[2..])));
                }
                opening.next = Next::Settings { left: left - 6 };
            }),
            Next::Settings { left } => {
                self.next = Next::Skip { left };
                bytes
            }
            Next::WindowUpdate => self.collect(bytes, 4, |opening, increment| {
                opening.window_update = be32(increment) & 0x7fff_ffff;
                opening.next = Next::FrameHeader;
            }),
            Next::HeadersStart { stream, flags, len } => {
                let start = headers_start_len(flags);
                self.collect(bytes, start, |opening, fields| opening.read_headers_start(stream, flags, len, fields))
            }
            Next::Block { left, padding, last } => {
                let (piece, rest) = bytes.split_at(left.min(bytes.len()));
                let room = MAX_BLOCK - self.block.len();
                self.block.extend_from_slice(&piece[..piece.len().min(room)]);
                self.next = block(left - piece.len(), padding, last);
                rest
            }
            Next::Skip { left } => {
                let (skipped, rest) = bytes.split_at(left.min(bytes.len()));
                self.next = skip(left - skipped.len());
                rest
            }
            Next::End | Next::NotHttp2 => &[],
        }
    }

    /// Calls `read` with the next `len` bytes, once they are all there.
    fn collect<'b>(&mut self, bytes: &'b [u8], len: usize, read: impl FnOnce(&mut Self, &[u8])) -> &'b [u8] {
        let (piece, rest) = bytes.split_at(bytes.len().min(len - self.partial.len()));
        self.partial.extend_from_slice(piece);
        if self.partial.len() == len {
            let mut partial = std::mem::take(&mut self.partial);
            read(self, &partial);
            // Its memory is used again for the next one.
            partial.clear();
            self.partial = partial;
        }
        rest
    }

    fn read_preface<'b>(&mut self, bytes: &'b [u8]) -> &'b [u8] {
        let before = self.partial.len();
        self.partial.extend_from_slice(bytes);
        match start(&self.partial) {
            Start::Incomplete => &[],
            Start::NotHttp2 => {
                self.partial = Vec::new();
                self.next = Next::NotHttp2;
                &[]
            }
            Start::Http2 { frames_at } => {
                self.partial = Vec::new();
                self.next = Next::FrameHeader;
                // Without its last byte the start was incomplete, so that
                // one is in `bytes`.
                &bytes[frames_at - before..]
            }
        }
    }

    fn read_frame_header(&mut self, header: &[u8]) {
        let len = be32(&[0, header[0], header[1], header[2]]) as usize;
        let (kind, flags, stream) = (header[3], header[4], be32(&header[5..]) & 0x7fff_ffff);
        self.next = match kind {
            kind::SETTINGS if flags & flag::ACK == 0 => Next::Settings { left: len },
            kind::WINDOW_UPDATE if stream == 0 && len == 4 => Next::WindowUpdate,
            kind::HEADERS if headers_start_len(flags) > 0 => Next::HeadersStart { stream, flags, len },
            kind::HEADERS | kind::CONTINUATION => block(len, 0, flags & flag::END_HEADERS != 0),
            _ => skip(len),
        };
    }

    /// The padding length and the priority of a HEADERS frame of `len`
    /// bytes, when its flags say that it has them.
    fn read_headers_start(&mut self, stream: u32, flags: u8, len: usize, mut fields: &[u8]) {
        let mut padding = 0;
        if flags & flag::PADDED != 0 {
            padding = fields[0].into();
            fields = &fields[1..];
        }
        if flags & flag::PRIORITY != 0 {
            let dependency = be32(fields);
            self.priority = Some(Priority {
                stream,
                exclusive: dependency >> 31 == 1,
                depends_on: dependency & 0x7fff_ffff,
                weight: fields[4],
            });
        }
        let left = len.saturating_sub(headers_start_len(flags) + padding);
        self.next = block(left, padding, flags & flag::END_HEADERS != 0);
    }

    /// The fingerprint, in the form Akamai described:
    /// `1:65536;2:0;4:6291456;6:262144|15663105|1:1:0:256|m,a,s,p`. These
    /// are the settings, the window update of the connection, the priority
    /// of the first request (`stream:exclusive:depends on:weight`, or `0`)
    /// and the order of its pseudo headers (method, authority, scheme,
    /// path). `None` for a connection that is not HTTP/2, or not yet.
    pub fn fingerprint(&self) -> Option<String> {
        if matches!(self.next, Next::Preface | Next::NotHttp2) {
            return None;
        }
        let mut text = String::with_capacity(96);
        for (i, (id, value)) in self.settings.iter().enumerate() {
            let _ = write!(text, "{}{id}:{value}", if i == 0 { "" } else { ";" });
        }
        let _ = write!(text, "|{}|", self.window_update);
        match &self.priority {
            None => text.push('0'),
            Some(Priority { stream, exclusive, depends_on, weight }) => {
                let _ = write!(text, "{stream}:{}:{depends_on}:{}", u8::from(*exclusive), u16::from(*weight) + 1);
            }
        }
        text.push('|');
        for (i, letter) in pseudo_headers(&self.block).into_iter().enumerate() {
            if i > 0 {
                text.push(',');
            }
            text.push(letter);
        }
        Some(text)
    }
}

/// A piece of the header block, or what comes after an empty one. The
/// padding of the last one is not waited for: a server does not either.
fn block(left: usize, padding: usize, last: bool) -> Next {
    match (left, last) {
        (0, true) => Next::End,
        (0, false) => skip(padding),
        _ => Next::Block { left, padding, last },
    }
}

fn skip(left: usize) -> Next {
    if left == 0 { Next::FrameHeader } else { Next::Skip { left } }
}

/// The bytes a HEADERS frame with these flags has before its header block.
fn headers_start_len(flags: u8) -> usize {
    usize::from(flags & flag::PADDED != 0) + if flags & flag::PRIORITY != 0 { 5 } else { 0 }
}

/// The number in the first four bytes.
fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// What the first bytes of a connection are.
#[derive(Debug, PartialEq)]
enum Start {
    Incomplete,
    NotHttp2,
    /// An HTTP/2 preface, with the frames after it.
    Http2 {
        frames_at: usize,
    },
}

/// Finds the HTTP/2 preface at the start of a connection, or after the
/// PROXY protocol header a load balancer put there.
fn start(bytes: &[u8]) -> Start {
    let preface_at = match proxy_header(bytes) {
        Some(len) => len,
        None => return Start::Incomplete,
    };
    let rest = bytes.get(preface_at..).unwrap_or_default();
    let compared = rest.len().min(PREFACE.len());
    if rest[..compared] != PREFACE[..compared] {
        Start::NotHttp2
    } else if compared < PREFACE.len() {
        Start::Incomplete
    } else {
        Start::Http2 { frames_at: preface_at + PREFACE.len() }
    }
}

/// The length of the PROXY protocol header (version 1 or 2) `bytes` start
/// with, 0 without one; `None` when it is not complete.
fn proxy_header(bytes: &[u8]) -> Option<usize> {
    const V1: &[u8] = b"PROXY ";
    const V1_MAX: usize = 107;
    const V2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";

    let starts = |with: &[u8]| !bytes.is_empty() && bytes.iter().zip(with).all(|(a, b)| a == b);
    if starts(V1) {
        match bytes.iter().position(|&byte| byte == b'\n') {
            Some(end) => Some(end + 1),
            None if bytes.len() < V1_MAX => None,
            None => Some(0),
        }
    } else if starts(V2) {
        // The signature, the version, the family, and the length of the rest.
        let len = bytes.get(14..16)?;
        Some(16 + usize::from(u16::from_be_bytes([len[0], len[1]])))
    } else {
        Some(0)
    }
}

/// The first letters of the pseudo headers in a header block (HPACK, RFC
/// 7541), in order; of as much of the block as there is.
fn pseudo_headers(block: &[u8]) -> Vec<char> {
    let mut letters = Vec::with_capacity(4);
    let mut fields = Hpack { block, added: Vec::new() };
    while letters.len() < 4
        && let Some(name) = fields.next_name()
    {
        letters.extend(name);
    }
    letters
}

/// Reads the names of a header block that is the first one of its
/// connection.
struct Hpack<'b> {
    block: &'b [u8],
    /// The fields the block added to the dynamic table, oldest first.
    added: Vec<Option<char>>,
}

impl<'b> Hpack<'b> {
    /// The next field: the letter of a pseudo header, or nothing for
    /// another one. `None` at the end.
    fn next_name(&mut self) -> Option<Option<char>> {
        let first = *self.block.first()?;
        if first & 0x80 != 0 {
            let index = self.number(7)?;
            return Some(self.indexed(index));
        }
        if first & 0xe0 == 0x20 {
            self.number(5)?; // The size of the dynamic table.
            return Some(None);
        }
        let add = first & 0x40 != 0;
        let index = self.number(if add { 6 } else { 4 })?;
        let name = if index == 0 { self.string().map(pseudo_header)? } else { self.indexed(index) };
        if add {
            self.added.push(name);
        }
        // The name counts even when the value is not all there.
        if self.string().is_none() {
            self.block = &[];
        }
        Some(name)
    }

    /// The name of an entry of the static table (its first seven are the
    /// pseudo headers of a request) or of the dynamic one.
    fn indexed(&self, index: usize) -> Option<char> {
        const STATIC: usize = 61;
        match index {
            1 => Some('a'),
            2 | 3 => Some('m'),
            4 | 5 => Some('p'),
            6 | 7 => Some('s'),
            // The newest entry has the lowest index.
            _ => *self.added.iter().nth_back(index.checked_sub(STATIC + 1)?)?,
        }
    }

    /// A number with a prefix of `bits` bits.
    fn number(&mut self, bits: u32) -> Option<usize> {
        let max = (1 << bits) - 1;
        let mut number = usize::from(self.byte()?) & max;
        if number == max {
            for shift in [0, 7, 14, 21] {
                let byte = self.byte()?;
                number += usize::from(byte & 0x7f) << shift;
                if byte & 0x80 == 0 {
                    return Some(number);
                }
            }
            return None;
        }
        Some(number)
    }

    /// A string, and whether it is Huffman coded.
    fn string(&mut self) -> Option<(bool, &'b [u8])> {
        let huffman = self.block.first()? & 0x80 != 0;
        let len = self.number(7)?;
        let (string, rest) = self.block.split_at_checked(len)?;
        self.block = rest;
        Some((huffman, string))
    }

    fn byte(&mut self) -> Option<u8> {
        let (&byte, rest) = self.block.split_first()?;
        self.block = rest;
        Some(byte)
    }
}

/// The letter of the pseudo header with this name, plain or Huffman coded.
/// A request has these four; a server refuses one with another.
fn pseudo_header((huffman, name): (bool, &[u8])) -> Option<char> {
    const NAMES: [(&[u8], &[u8], char); 4] = [
        (b":method", b"\xb9\x49\x53\x39\xe4", 'm'),
        (b":authority", b"\xb8\x3b\x53\x39\xec\x32\x7d\x7f", 'a'),
        (b":scheme", b"\xb8\x82\x4e\x5a\x4b", 's'),
        (b":path", b"\xb9\x58\xd3\x3f", 'p'),
    ];
    NAMES.iter().find(|(plain, coded, _)| name == if huffman { *coded } else { *plain }).map(|&(_, _, letter)| letter)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = (payload.len() as u32).to_be_bytes();
        [&len[1..], &[kind, flags], &stream.to_be_bytes(), payload].concat()
    }

    fn settings(settings: &[(u16, u32)]) -> Vec<u8> {
        let payload: Vec<u8> =
            settings.iter().flat_map(|(id, value)| [&id.to_be_bytes()[..], &value.to_be_bytes()].concat()).collect();
        frame(kind::SETTINGS, 0, 0, &payload)
    }

    /// Method, authority, scheme and path as Chrome writes them: the method
    /// and the scheme are in the static table, the others have their name
    /// there.
    const CHROME_BLOCK: &[u8] = b"\x82\x41\x03a.b\x87\x84\x40\x01x\x01y";

    /// What a Chrome opens its connection with.
    fn chrome() -> Vec<u8> {
        [
            PREFACE,
            &settings(&[(1, 65536), (2, 0), (4, 6291456), (6, 262144), (0x1a1a, 7)]),
            &frame(kind::WINDOW_UPDATE, 0, 0, &15663105u32.to_be_bytes()),
            &frame(
                kind::HEADERS,
                flag::END_HEADERS | flag::PRIORITY | 1,
                1,
                &[b"\x80\0\0\0\xff", CHROME_BLOCK].concat(),
            ),
        ]
        .concat()
    }
    const CHROME: &str = "1:65536;2:0;4:6291456;6:262144|15663105|1:1:0:256|m,a,s,p";

    /// Reads `bytes` in pieces of `size`, and gives the fingerprint and how
    /// many bytes were read when there was no more to learn.
    fn in_pieces(bytes: &[u8], size: usize) -> (Option<String>, Option<usize>) {
        let mut opening = Http2Opening::new();
        let mut read = 0;
        for piece in bytes.chunks(size) {
            read += piece.len();
            if !opening.read(piece) {
                return (opening.fingerprint(), Some(read));
            }
        }
        (opening.fingerprint(), None)
    }

    /// The fingerprint of `bytes`, which does not depend on how they come.
    #[track_caller]
    fn fingerprint(bytes: &[u8]) -> Option<String> {
        let (whole, _) = in_pieces(bytes, bytes.len().max(1));
        for size in 1..bytes.len().min(200) {
            assert_eq!(in_pieces(bytes, size).0, whole, "in pieces of {size}");
        }
        whole
    }

    /// The fingerprint of a request with this header block.
    #[track_caller]
    fn of_block(block: &[u8]) -> String {
        fingerprint(&[PREFACE, &frame(kind::HEADERS, flag::END_HEADERS, 1, block)].concat()).unwrap()
    }

    #[test]
    fn a_browser() {
        assert_eq!(fingerprint(&chrome()).as_deref(), Some(CHROME));
        // Nothing after the headers is read.
        let (len, more) = (chrome().len(), [&chrome()[..], &settings(&[(3, 1)])].concat());
        assert_eq!(in_pieces(&more, 1), (Some(CHROME.to_owned()), Some(len)));
    }

    #[test]
    fn a_client_without_settings_window_and_priority() {
        assert_eq!(of_block(b"\x82\x87\x84\x01\x03a.b"), "|0|0|m,s,p,a");
    }

    #[test]
    fn what_is_there_at_any_time() {
        let bytes = chrome();
        let mut opening = Http2Opening::new();
        assert_eq!(opening.fingerprint(), None);
        opening.read(PREFACE);
        assert_eq!(opening.fingerprint().as_deref(), Some("|0|0|"));
        let method_and_name_of_authority = bytes.len() - CHROME_BLOCK.len() + 2;
        opening.read(&bytes[PREFACE.len()..method_and_name_of_authority]);
        assert_eq!(opening.fingerprint().as_deref(), Some("1:65536;2:0;4:6291456;6:262144|15663105|1:1:0:256|m,a"));
    }

    #[test]
    fn frames_that_say_nothing_are_skipped() {
        let bytes = [
            PREFACE,
            &frame(kind::SETTINGS, flag::ACK, 0, b""),
            &frame(0x2a, 0xff, 0, &[0; 300]),
            &frame(2, 0, 3, b"\0\0\0\0\xc8"),
            // The window of a stream, and one of a wrong size.
            &frame(kind::WINDOW_UPDATE, 0, 3, &[9; 4]),
            &frame(kind::WINDOW_UPDATE, 0, 0, &[9; 5]),
            // Settings in two frames, the second one with a piece too much.
            &settings(&[(3, 100)]),
            &frame(kind::SETTINGS, 0, 0, b"\0\x04\0\0\0\x05\0\x01"),
            &frame(kind::HEADERS, flag::END_HEADERS, 1, b"\x82"),
        ]
        .concat();
        assert_eq!(fingerprint(&bytes).as_deref(), Some("3:100;4:5|0|0|m"));
    }

    #[test]
    fn the_padding_is_not_waited_for() {
        let padded = [b"\x05", CHROME_BLOCK, &[0; 5]].concat();
        let bytes = [PREFACE, &frame(kind::HEADERS, flag::END_HEADERS | flag::PADDED, 1, &padded)].concat();
        assert_eq!(fingerprint(&bytes).as_deref(), Some("|0|0|m,a,s,p"));
        assert_eq!(in_pieces(&bytes, 1).1, Some(bytes.len() - 5));
        // More padding than frame: what a server answers with an error.
        let bytes = [PREFACE, &frame(kind::HEADERS, flag::END_HEADERS | flag::PADDED, 1, b"\xff\x82")].concat();
        assert_eq!(fingerprint(&bytes).as_deref(), Some("|0|0|"));
    }

    #[test]
    fn a_block_in_several_frames() {
        for cut in 0..=CHROME_BLOCK.len() {
            let (first, rest) = CHROME_BLOCK.split_at(cut);
            let first = [b"\x02\0\0\0\x03\x10", first, b"\0\0"].concat();
            let bytes = [
                PREFACE,
                &frame(kind::HEADERS, flag::PADDED | flag::PRIORITY, 5, &first),
                &frame(kind::CONTINUATION, 0, 5, b""),
                &frame(kind::CONTINUATION, flag::END_HEADERS, 5, rest),
            ]
            .concat();
            assert_eq!(fingerprint(&bytes).as_deref(), Some("|0|5:0:3:17|m,a,s,p"), "{cut}");
        }
    }

    #[test]
    fn the_names_of_pseudo_headers() {
        // New names, plain and Huffman coded.
        assert_eq!(of_block(b"\0\x07:method\x03GET\x10\x05:path\x01/\x40\x07:scheme\x01s\x0f\0"), "|0|0|m,p,s");
        assert_eq!(
            of_block(
                b"\0\x85\xb9\x49\x53\x39\xe4\x03GET\0\x84\xb9\x58\xd3\x3f\x01/\0\x85\xb8\x82\x4e\x5a\x4b\x01s\0\x88\xb8\x3b\x53\x39\xec\x32\x7d\x7f\x01h"
            ),
            "|0|0|m,p,s,a"
        );
        // By the dynamic table: the newest entry is 62.
        assert_eq!(of_block(b"\x20\x40\x05:path\x01/\x40\x01x\x01y\xbf\xbe\xc0\x82"), "|0|0|p,p,m");
        // No pseudo header, and an index of nothing.
        assert_eq!(of_block(b"\0\x01x\x01y\xff\x80\x80\x80\x80\x80"), "|0|0|");
        assert_eq!(of_block(b"\x82\x80\xff\xff\xff\xff\x7f\x84"), "|0|0|m,p");
        // The first four.
        assert_eq!(of_block(b"\x82\x82\x82\x84\x87"), "|0|0|m,m,m,p");
    }

    #[test]
    fn after_a_proxy_protocol_header() {
        let v1 = b"PROXY TCP4 192.0.2.1 192.0.2.2 56324 443\r\n";
        let v2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c";
        assert_eq!(fingerprint(&[v1, &chrome()[..]].concat()).as_deref(), Some(CHROME));
        assert_eq!(fingerprint(&[v2, &chrome()[..]].concat()).as_deref(), Some(CHROME));
        assert!(Http2Opening::may_start_with(v1));
        assert!(Http2Opening::may_start_with(&v2[..1]));
    }

    #[test]
    fn what_is_not_http2() {
        for bytes in [
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n",
            b"PUT",
            b"PROXY TCP4 192.0.2.1 192.0.2.2 56324 443\r\nGET / HTTP/1.1\r\n",
            &[b"PROXY ", &[b'x'; 200][..]].concat(),
        ] {
            assert_eq!(fingerprint(bytes), None);
            assert!(!Http2Opening::may_start_with(bytes));
            assert!(!Http2Opening::new().read(bytes));
        }
        assert!(Http2Opening::may_start_with(b"P"));
        assert!(Http2Opening::may_start_with(b"PRI * H"));
    }

    #[test]
    fn what_is_kept_is_bounded() {
        let many: Vec<_> = (0..1000).map(|value| (1, value)).collect();
        let huge = [b"\x82", &[0xff; 3 * MAX_BLOCK][..]].concat();
        let bytes =
            [PREFACE, &settings(&many), &settings(&many), &frame(kind::HEADERS, flag::END_HEADERS, 1, &huge)].concat();
        let mut opening = Http2Opening::new();
        assert!(!opening.read(&bytes));
        assert_eq!(opening.settings.len(), MAX_SETTINGS);
        assert_eq!(opening.block.len(), MAX_BLOCK);
        assert!(opening.fingerprint().unwrap().ends_with("|0|0|m"));
    }
}
