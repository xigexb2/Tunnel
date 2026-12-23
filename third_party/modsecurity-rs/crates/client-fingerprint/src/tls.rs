//! JA3 and JA4: fingerprints of a TLS ClientHello.

use std::fmt::{Display, Write};

use md5::Md5;
use sha2::{Digest, Sha256};

use crate::is_grease;

/// The types of the extensions a fingerprint reads.
mod extension {
    pub const SERVER_NAME: u16 = 0;
    pub const SUPPORTED_GROUPS: u16 = 10;
    pub const EC_POINT_FORMATS: u16 = 11;
    pub const SIGNATURE_ALGORITHMS: u16 = 13;
    pub const ALPN: u16 = 16;
    pub const SUPPORTED_VERSIONS: u16 = 43;
}

/// What JA3 and JA4 take from a ClientHello. The lists are in the order of
/// the message, without their GREASE values.
#[derive(Debug)]
pub struct ClientHello {
    /// `legacy_version`, which is TLS 1.2 in a TLS 1.3 ClientHello.
    legacy_version: u16,
    /// The highest of `supported_versions`.
    supported_version: Option<u16>,
    ciphers: Vec<u16>,
    /// Whether a GREASE value was among the ciphers.
    greased: bool,
    extensions: Vec<u16>,
    groups: Vec<u16>,
    point_formats: Vec<u8>,
    signature_algorithms: Vec<u16>,
    /// The first and the last byte of the first protocol of ALPN.
    alpn: Option<[u8; 2]>,
}

/// The order of the extensions in a JA3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionOrder {
    /// The order of the ClientHello, as JA3 defines it. Browsers shuffle
    /// their extensions on every connection, so it never repeats for them.
    Wire,
    Sorted,
}

/// What carries the TLS handshake (the first letter of a JA4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Quic,
}

impl ClientHello {
    /// Reads a ClientHello: the handshake message, with its header of four
    /// bytes. `None` when it is none. An extension whose content does not
    /// have the form it should counts as one that is empty: the TLS library
    /// decides whether the handshake goes on, and a client must not get rid
    /// of its fingerprint with one it ignores.
    pub fn parse<'m>(message: &'m [u8]) -> Option<Self> {
        const CLIENT_HELLO: u8 = 1;

        let mut message = Reader(message);
        if message.u8()? != CLIENT_HELLO {
            return None;
        }
        message.take(3)?; // The length of the message.
        let legacy_version = message.u16()?;
        message.take(32)?; // The random.
        message.list8()?; // The session.
        let cipher_list = message.list16()?;
        message.list8()?; // The compression methods.

        let mut kinds = Vec::new();
        let (mut groups, mut formats, mut algorithms, mut protocols, mut versions) = (None, None, None, None, None);
        let mut extensions = Reader(message.list16().unwrap_or_default());
        while let Some((kind, content)) = extensions.u16().zip(extensions.list16()) {
            if !is_grease(kind) {
                kinds.push(kind);
            }
            let content_of = match kind {
                extension::SUPPORTED_GROUPS => &mut groups,
                extension::EC_POINT_FORMATS => &mut formats,
                extension::SIGNATURE_ALGORITHMS => &mut algorithms,
                extension::ALPN => &mut protocols,
                extension::SUPPORTED_VERSIONS => &mut versions,
                _ => continue,
            };
            // The first one of a kind counts.
            content_of.get_or_insert(content);
        }

        let list8 = |content: Option<&'m [u8]>| Reader(content?).list8();
        let list16 = |content: Option<&'m [u8]>| Reader(content?).list16();
        let ciphers = u16s(cipher_list);
        Some(ClientHello {
            legacy_version,
            supported_version: u16s(list8(versions).unwrap_or_default()).into_iter().max(),
            greased: ciphers.len() < cipher_list.len() / 2,
            ciphers,
            extensions: kinds,
            groups: u16s(list16(groups).unwrap_or_default()),
            point_formats: list8(formats).unwrap_or_default().to_vec(),
            signature_algorithms: u16s(list16(algorithms).unwrap_or_default()),
            alpn: list8(list16(protocols)).and_then(|first| Some([*first.first()?, *first.last()?])),
        })
    }

    /// Whether the client mixes GREASE values into its ciphers (as browsers
    /// do).
    pub fn greased(&self) -> bool {
        self.greased
    }

    /// The JA3 string: version, ciphers, extensions, groups and point
    /// formats, as decimal numbers.
    pub fn ja3(&self, order: ExtensionOrder) -> String {
        let mut extensions = self.extensions.clone();
        if order == ExtensionOrder::Sorted {
            extensions.sort_unstable();
        }
        format!(
            "{},{},{},{},{}",
            self.legacy_version,
            Joined('-', &self.ciphers),
            Joined('-', &extensions),
            Joined('-', &self.groups),
            Joined('-', &self.point_formats)
        )
    }

    /// The JA4, `t13d1516h2_8daaf6152771_e5627efa2ab1` for example: the
    /// transport, the version, whether there is a server name, the numbers
    /// of ciphers and of extensions and the first protocol; the hash of the
    /// ciphers; and the one of the extensions and signature algorithms.
    pub fn ja4(&self, transport: Transport) -> String {
        let transport = match transport {
            Transport::Tcp => 't',
            Transport::Quic => 'q',
        };
        let version = match self.supported_version.unwrap_or(self.legacy_version) {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            0x0300 => "s3",
            _ => "00",
        };
        let server_name = if self.extensions.contains(&extension::SERVER_NAME) { 'd' } else { 'i' };
        let alpn = match self.alpn {
            None => "00".to_owned(),
            Some([first, last]) if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() => {
                format!("{}{}", char::from(first), char::from(last))
            }
            Some([first, last]) => format!("{:x}{:x}", first >> 4, last & 0xf),
        };

        let mut ciphers = self.ciphers.clone();
        ciphers.sort_unstable();
        // The server name and the protocols say where the client goes to,
        // not what it is.
        let mut extensions = self.extensions.clone();
        extensions.retain(|&kind| kind != extension::SERVER_NAME && kind != extension::ALPN);
        extensions.sort_unstable();
        let mut hashed_extensions = hex_list(&extensions);
        if !extensions.is_empty() && !self.signature_algorithms.is_empty() {
            hashed_extensions = format!("{hashed_extensions}_{}", hex_list(&self.signature_algorithms));
        }

        format!(
            "{transport}{version}{server_name}{:02}{:02}{alpn}_{}_{}",
            ciphers.len().min(99),
            self.extensions.len().min(99),
            ja4_hash(&hex_list(&ciphers)),
            ja4_hash(&hashed_extensions)
        )
    }
}

/// The JA3 hash: the MD5 of the JA3 string.
pub fn ja3_hash(ja3: &str) -> String {
    hex(&Md5::digest(ja3))
}

/// The first 12 digits of the SHA-256 of a list; zeros for an empty one.
fn ja4_hash(list: &str) -> String {
    if list.is_empty() { "0".repeat(12) } else { hex(&Sha256::digest(list)[..6]) }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(2 * bytes.len()), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

/// `1301,1302`: a list as JA4 hashes it.
fn hex_list(values: &[u16]) -> String {
    let mut list = String::with_capacity(5 * values.len());
    for (i, value) in values.iter().enumerate() {
        let _ = write!(list, "{}{value:04x}", if i == 0 { "" } else { "," });
    }
    list
}

/// Values with a separator between them.
struct Joined<'a, T>(char, &'a [T]);

impl<T: Display> Display for Joined<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, value) in self.1.iter().enumerate() {
            if i > 0 {
                f.write_char(self.0)?;
            }
            value.fmt(f)?;
        }
        Ok(())
    }
}

/// The 16 bit numbers of a list, without the GREASE ones.
fn u16s(list: &[u8]) -> Vec<u16> {
    list.as_chunks().0.iter().map(|&number| u16::from_be_bytes(number)).filter(|&value| !is_grease(value)).collect()
}

/// Reads from the front of a message; `None` when it is too short.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|byte| byte[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// A list with its length in one byte before it.
    fn list8(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()?;
        self.take(len.into())
    }

    /// A list with its length in two bytes before it.
    fn list16(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(len.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ClientHello with these ciphers and extensions.
    fn hello(version: u16, ciphers: &[u16], extensions: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend([7; 32]);
        body.extend([2, 1, 1]);
        body.extend(list16(&numbers(ciphers)));
        body.extend([1, 0]);
        let mut list = Vec::new();
        for (kind, content) in extensions {
            list.extend(kind.to_be_bytes());
            list.extend(list16(content));
        }
        body.extend(list16(&list));
        let mut message = vec![1, 0];
        message.extend(list16(&body));
        message
    }

    fn numbers(values: &[u16]) -> Vec<u8> {
        values.iter().flat_map(|value| value.to_be_bytes()).collect()
    }

    fn list16(bytes: &[u8]) -> Vec<u8> {
        let len = u16::try_from(bytes.len()).unwrap();
        [&len.to_be_bytes(), bytes].concat()
    }

    fn parse(message: &[u8]) -> ClientHello {
        ClientHello::parse(message).unwrap()
    }

    /// The example of the JA4 specification (a Chrome), with the GREASE
    /// values such a browser adds.
    fn chrome() -> Vec<u8> {
        hello(
            0x0303,
            &[
                0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
                0x009d, 0x002f, 0x0035,
            ],
            &[
                (0x1a1a, b""),
                (0x001b, b"\x02\0\x02"),
                (0x0000, b"\0\x06\0\0\x03a.b"),
                (0x0033, b""),
                (0x0010, b"\0\x0c\x02h2\x08http/1.1"),
                (0x4469, b""),
                (0x0017, b""),
                (0x002d, b""),
                (0x000d, &list16(&numbers(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]))),
                (0x0005, b""),
                (0x0023, b""),
                (0x0012, b""),
                (0x002b, b"\x06\xfa\xfa\x03\x04\x03\x03"),
                (0xff01, b"\0"),
                (0x000b, b"\x01\0"),
                (0x000a, &list16(&numbers(&[0xaaaa, 29, 23, 24]))),
                (0x0015, b"\0\0"),
            ],
        )
    }

    #[test]
    fn ja4_of_the_specification() {
        let hello = parse(&chrome());
        assert_eq!(hello.ja4(Transport::Tcp), "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(hello.ja4(Transport::Quic), "q13d1516h2_8daaf6152771_e5627efa2ab1");
        assert!(hello.greased());
    }

    #[test]
    fn ja3_of_the_specification() {
        // The two examples of JA3's README.
        let ciphers = [47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4];
        let groups = list16(&numbers(&[23, 24, 25]));
        let hello = parse(&self::hello(769, &ciphers, &[(0, b""), (10, &groups), (11, b"\x01\0")]));
        let ja3 = hello.ja3(ExtensionOrder::Wire);
        assert_eq!(ja3, "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0");
        assert_eq!(ja3_hash(&ja3), "ada70206e40642a3e4461f35503241d5");
        assert!(!hello.greased());

        let hello = parse(&self::hello(769, &[4, 5, 10, 9, 100, 98, 3, 6, 19, 18, 99], &[]));
        let ja3 = hello.ja3(ExtensionOrder::Wire);
        assert_eq!(ja3, "769,4-5-10-9-100-98-3-6-19-18-99,,,");
        assert_eq!(ja3_hash(&ja3), "de350869b8c85de67a350c8d186f11e6");
    }

    #[test]
    fn ja3_orders() {
        let hello = parse(&self::hello(771, &[4865], &[(51, b""), (0x3a3a, b""), (0, b""), (43, b"")]));
        assert_eq!(hello.ja3(ExtensionOrder::Wire), "771,4865,51-0-43,,");
        assert_eq!(hello.ja3(ExtensionOrder::Sorted), "771,4865,0-43-51,,");
    }

    #[test]
    fn ja4_first_part() {
        let ja4 = |message: &[u8]| parse(message).ja4(Transport::Tcp);
        let start = |message: &[u8]| ja4(message)[..10].to_owned();
        let alpn = |protocol: &[u8]| {
            let protocol = [&[protocol.len() as u8], protocol].concat();
            start(&hello(0x0303, &[1], &[(16, &list16(&protocol))]))
        };
        // No extensions, and no hash of them.
        assert_eq!(ja4(&hello(0x0303, &[0x1301], &[])), "t12i010000_0f2cb44170f4_000000000000");
        assert_eq!(start(&hello(0x0302, &[], &[])), "t11i000000");
        assert_eq!(start(&hello(0x0301, &[], &[])), "t10i000000");
        assert_eq!(start(&hello(0x0300, &[], &[])), "ts3i000000");
        assert_eq!(start(&hello(0x0305, &[], &[])), "t00i000000");
        // The protocol: first and last character, or digits of them.
        assert_eq!(alpn(b"http/1.1"), "t12i0101h1");
        assert_eq!(alpn(b"h"), "t12i0101hh");
        assert_eq!(alpn(b"\xab\xcd"), "t12i0101ad");
        assert_eq!(alpn(b"h\xcd"), "t12i01016d");
        assert_eq!(alpn(b""), "t12i010100");
        // The counts have two digits.
        assert_eq!(start(&hello(0x0303, &[1; 200], &[])), "t12i990000");
    }

    #[test]
    fn an_extension_that_is_not_well_formed_hides_nothing() {
        let broken: [(u16, &[u8]); 6] =
            [(10, b"\0\x09\0"), (11, b"\x07"), (13, b"\xff"), (16, b"\0\x05\x09h"), (43, b""), (51, b"")];
        let hello = parse(&self::hello(771, &[4865], &broken));
        assert_eq!(hello.ja3(ExtensionOrder::Wire), "771,4865,10-11-13-16-43-51,,");
        assert!(hello.ja4(Transport::Tcp).starts_with("t12i010600_"));
        // The first one of a kind counts.
        let hello = parse(&self::hello(771, &[4865], &[(11, b"\x01\0"), (11, b"\x01\x02")]));
        assert_eq!(hello.ja3(ExtensionOrder::Wire), "771,4865,11-11,,0");
    }

    #[test]
    fn what_is_no_client_hello() {
        let message = chrome();
        assert!(ClientHello::parse(b"").is_none());
        assert!(ClientHello::parse(&[&[2], &message[1..]].concat()).is_none());
        // Cut anywhere: never a panic, and the part before the extensions is
        // what a ClientHello must have.
        let extensions = 4 + 2 + 32 + 3 + 2 + 32 + 2;
        for end in 0..message.len() {
            assert_eq!(ClientHello::parse(&message[..end]).is_some(), end >= extensions, "{end}");
        }
    }
}
