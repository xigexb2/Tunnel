//! The `@rbl` operator: looks the input (an IPv4 or IPv6 address, or a
//! domain) up in a DNS block list.
//!
//! The DNS lookup uses the platform `getaddrinfo` (no hints, first
//! result).

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::{Context, Operator, Param};

/// The block list service, recognized from the parameter. It decides
/// whether an access key is needed and how an answer is logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RblProvider {
    /// Any other list.
    Other,
    /// httpbl.org: it needs the access key of `SecHttpBlKey`.
    Httpbl,
    /// uribl.com
    Uribl,
    /// spamhaus.org
    Spamhaus,
}

#[derive(Debug)]
pub struct Rbl {
    /// The name of the list.
    param: Param,
    provider: RblProvider,
}

/// The address `value` is, if it is exactly one: an IPv4 address (four
/// numbers from 0 to 255) or an IPv6 address as text (RFC 4291, without
/// brackets or a zone), nothing around it. An IPv4-mapped IPv6 address
/// (`::ffff:192.0.2.1`, how a dual-stack socket reports an IPv4 client) is
/// the IPv4 address: lists have it under that one.
fn ip_address(value: &[u8]) -> Option<IpAddr> {
    let address: IpAddr = std::str::from_utf8(value).ok()?.parse().ok()?;
    Some(match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        v4 => v4,
    })
}

/// The labels of `ip` in a list's zone (RFC 5782, section 2.4): its 32
/// hexadecimal digits, the last one first, each followed by a dot.
fn reversed_nibbles(ip: Ipv6Addr) -> String {
    let mut labels = String::with_capacity(64);
    for octet in ip.octets().iter().rev() {
        write!(labels, "{:x}.{:x}.", octet & 0xf, octet >> 4).expect("writing to a String");
    }
    labels
}

impl Rbl {
    pub fn new(param: Param) -> Self {
        let contains = |needle: &[u8]| param.literal.windows(needle.len()).any(|w| w == needle);
        let provider = if contains(b"httpbl.org") {
            RblProvider::Httpbl
        } else if contains(b"uribl.com") {
            RblProvider::Uribl
        } else if contains(b"spamhaus.org") {
            RblProvider::Spamhaus
        } else {
            RblProvider::Other
        };
        Rbl { param, provider }
    }

    /// The DNS name to query for `ip_str`: the reversed address before the
    /// list's name (the four numbers of an IPv4 address, the 32 nibbles of
    /// an IPv6 address), or the value itself when it is not exactly an
    /// address. `None` when there is nothing to query: the list needs
    /// `SecHttpBlKey` and it is not set, or the address is an IPv6 one and
    /// the list is httpbl.org, which has IPv4 addresses only.
    fn query_name(&self, ip_str: &[u8], cx: &dyn Context) -> Option<Vec<u8>> {
        let service = &self.param.literal;

        let Some(ip) = ip_address(ip_str) else {
            crate::ms_dbg!(
                cx,
                0,
                "Failed to understand `{}' as a valid IP address, assuming domain format input",
                String::from_utf8_lossy(ip_str)
            );
            let mut addr = ip_str.to_vec();
            addr.push(b'.');
            addr.extend_from_slice(service);
            return Some(addr);
        };

        let key = cx.httpbl_key();
        let needs_key = self.provider == RblProvider::Httpbl;
        if needs_key && key.is_empty() {
            crate::ms_dbg!(
                cx,
                0,
                "Missing RBL key, cannot continue with the operator execution, please set the key using: SecHttpBlKey"
            );
            return None;
        }

        let mut addr = match ip {
            IpAddr::V4(ip) => {
                let [h0, h1, h2, h3] = ip.octets();
                format!("{h3}.{h2}.{h1}.{h0}.").into_bytes()
            }
            IpAddr::V6(_) if self.provider == RblProvider::Httpbl => {
                crate::ms_dbg!(
                    cx,
                    4,
                    "RBL lookup of {} skipped: httpbl.org lists IPv4 addresses only.",
                    String::from_utf8_lossy(ip_str)
                );
                return None;
            }
            IpAddr::V6(ip) => reversed_nibbles(ip).into_bytes(),
        };
        addr.extend_from_slice(service);

        if needs_key {
            addr = [key, b".", &addr].concat();
        }
        Some(addr)
    }
}

/// What a list's `answer` (the address its DNS name resolved to) says:
/// `Ok` with the debug log level and what the log says after "RBL lookup
/// of ... succeeded", or `Err` with why it is not a listing.
///
/// Lists answer within 127.0.0.0/8 (RFC 5782); any other address comes
/// from a resolver that rewrites unknown names, not from the list. Within
/// it, uribl.com and spamhaus.org also answer when they refuse a query
/// (most often one sent through a public resolver): those error codes are
/// not listings either.
fn read_answer(provider: RblProvider, answer: Ipv4Addr) -> Result<(u8, String), &'static str> {
    let [first, second, third, last] = answer.octets();
    if first != 127 {
        return Err("the answer is not in 127.0.0.0/8, so it does not come from the list");
    }
    let info = match provider {
        RblProvider::Other => return Ok((2, ".".to_string())),
        RblProvider::Httpbl => {
            // 127.days.score.type
            let kind = match last {
                0 => "Search Engine",
                1 => "Suspicious IP",
                2 => "Harvester IP",
                3 => "Suspicious harvester IP",
                4 => "Comment spammer IP",
                5 => "Suspicious comment spammer IP",
                6 => "Harvester and comment spammer IP",
                7 => "Suspicious harvester comment spammer IP",
                _ => "unknown type",
            };
            format!(" ({second} days since last activity, threat score {third}, {kind}).")
        }
        RblProvider::Uribl => match last {
            1 => return Err("uribl.com refused the query (127.0.0.1)"),
            255 => return Err("uribl.com refused the query (DNS IS BLOCKED)"),
            _ => {
                let lists: Vec<&str> = [(2, "BLACK"), (4, "GREY"), (8, "RED")]
                    .iter()
                    .filter(|(bit, _)| last & bit != 0)
                    .map(|(_, name)| *name)
                    .collect();
                if lists.is_empty() { " (WHITE).".to_string() } else { format!(" ({}).", lists.join(",")) }
            }
        },
        RblProvider::Spamhaus if [second, third] == [255, 255] => {
            return Err(match last {
                252 => "spamhaus.org refused the query: the list name is wrong (127.255.255.252)",
                254 => "spamhaus.org refused the query: it does not answer public resolvers (127.255.255.254)",
                255 => "spamhaus.org refused the query: too many queries (127.255.255.255)",
                _ => "spamhaus.org answered with an error code (127.255.255.x)",
            });
        }
        RblProvider::Spamhaus => match last {
            2 | 3 => " (Static UBE sources).".to_string(),
            4..=7 => " (Illegal 3rd party exploits).".to_string(),
            10 | 11 => " (Delivering unauthenticated SMTP email).".to_string(),
            _ => " ".to_string(),
        },
    };
    Ok((4, info))
}

/// Result of resolving a name with `getaddrinfo` (first entry only).
enum Resolved {
    Failed,
    V4(Ipv4Addr),
    OtherFamily(i32),
}

/// `getaddrinfo(host, NULL, NULL, &info)` and the family/address of the
/// first returned entry.
fn resolve(host: &[u8]) -> Resolved {
    let Ok(host) = std::str::from_utf8(host) else {
        return Resolved::Failed;
    };
    let first = dns_lookup::getaddrinfo(Some(host), None, None).ok().and_then(|mut entries| entries.next());
    match first {
        Some(Ok(info)) => match info.sockaddr {
            SocketAddr::V4(a) => Resolved::V4(*a.ip()),
            SocketAddr::V6(_) => Resolved::OtherFamily(info.address),
        },
        _ => Resolved::Failed,
    }
}

impl Operator for Rbl {
    fn name(&self) -> &'static str {
        "Rbl"
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }
    fn evaluate(&self, cx: &mut dyn Context, ip_str: &[u8]) -> bool {
        let Some(host) = self.query_name(ip_str, cx) else {
            return false;
        };
        let ip_s = String::from_utf8_lossy(ip_str).into_owned();

        match resolve(&host) {
            Resolved::Failed => {
                crate::ms_dbg!(cx, 5, "RBL lookup of {} failed.", ip_s);
                return false;
            }
            Resolved::OtherFamily(family) => {
                crate::ms_dbg!(cx, 7, "Unsupported address family: {}", family);
                return false;
            }
            Resolved::V4(answer) => match read_answer(self.provider, answer) {
                Ok((level, info)) => crate::ms_dbg!(cx, level, "RBL lookup of {} succeeded{}", ip_s, info),
                Err(why) => {
                    crate::ms_dbg!(cx, 4, "RBL lookup of {} failed: {}.", ip_s, why);
                    return false;
                }
            },
        }

        if cx.captures() {
            cx.set_capture(0, ip_str);
            crate::ms_dbg!(cx, 7, "Added RBL match TX.0: {}", ip_s);
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value is an address only when it is exactly one: no spaces,
    /// signs, numbers above 255 or text after the address.
    #[test]
    fn only_a_whole_ipv4_address_is_an_address() {
        let ipv4_address = |value: &[u8]| match ip_address(value) {
            Some(IpAddr::V4(ip)) => Some(ip),
            Some(IpAddr::V6(ip)) => panic!("{ip}"),
            None => None,
        };
        assert_eq!(ipv4_address(b"1.2.3.4"), Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(ipv4_address(b"255.0.0.255"), Some(Ipv4Addr::new(255, 0, 0, 255)));
        for not_one in [
            &b" 1. 2.3.4xyz"[..],
            b" 1.2.3.4",
            b"1.2.3.4 ",
            b"1.2.3.4:80",
            b"1.2.3.4, 5.6.7.8",
            b"+1.2.3.4",
            b"-1.2.3.4",
            b"999.1.1.1",
            b"01.2.3.4",
            b"1.2.3",
            b"a.b.c.d",
            b"",
        ] {
            assert_eq!(ipv4_address(not_one), None, "{:?}", String::from_utf8_lossy(not_one));
        }
    }

    #[test]
    fn a_value_that_is_not_an_address_is_looked_up_as_a_domain() {
        let op = Rbl::new(Param::from_text("zen.spamhaus.org"));
        assert_eq!(map(&op, b"1.2.3.4:80", None), b"1.2.3.4:80.zen.spamhaus.org".to_vec());
        assert_eq!(map(&op, b"999.1.1.1", None), b"999.1.1.1.zen.spamhaus.org".to_vec());
    }

    /// An IPv6 address is looked up as DNS block lists define it (RFC
    /// 5782, section 2.4): its nibbles reversed, under the list's name.
    #[test]
    fn an_ipv6_address_is_looked_up_by_its_reversed_nibbles() {
        let op = Rbl::new(Param::from_text("zen.spamhaus.org"));
        // The example of RFC 5782.
        assert_eq!(
            map(&op, b"2001:db8:1:2:3:4:567:89ab", None),
            b"b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.zen.spamhaus.org".to_vec()
        );
        assert_eq!(
            map(&op, b"::1", None),
            b"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.zen.spamhaus.org".to_vec()
        );
        // However it is written.
        assert_eq!(
            map(&op, b"2001:DB8:1:2:3:4:567:89AB", None),
            map(&op, b"2001:0db8:0001:0002:0003:0004:0567:89ab", None)
        );
        // An IPv4 client as a dual-stack socket reports it.
        assert_eq!(map(&op, b"::ffff:1.2.3.4", None), b"4.3.2.1.zen.spamhaus.org".to_vec());
        // Not exactly an address: a domain, as for IPv4.
        assert_eq!(map(&op, b"[::1]", None), b"[::1].zen.spamhaus.org".to_vec());
        assert_eq!(map(&op, b"fe80::1%eth0", None), b"fe80::1%eth0.zen.spamhaus.org".to_vec());
    }

    /// httpbl.org has no IPv6 addresses: nothing is looked up.
    #[test]
    fn httpbl_is_not_asked_for_an_ipv6_address() {
        let op = Rbl::new(Param::from_text("dnsbl.httpbl.org"));
        assert!(map(&op, b"2001:db8::1", Some("abcdefghijkl")).is_empty());
        assert_eq!(
            map(&op, b"::ffff:1.2.3.4", Some("abcdefghijkl")),
            b"abcdefghijkl.4.3.2.1.dnsbl.httpbl.org".to_vec()
        );
    }

    /// `op.query_name(ip)` with `SecHttpBlKey` set to `key` (empty when
    /// there is nothing to query).
    fn map(op: &Rbl, ip: &[u8], key: Option<&str>) -> Vec<u8> {
        let cx = crate::test_support::TestContext {
            httpbl_key: key.unwrap_or_default().as_bytes().to_vec(),
            ..Default::default()
        };
        op.query_name(ip, &cx).unwrap_or_default()
    }

    #[test]
    fn map_ip() {
        let op = Rbl::new(Param::from_text("sbl-xbl.spamhaus.org"));
        assert_eq!(op.provider, RblProvider::Spamhaus);
        assert_eq!(map(&op, b"1.2.3.4", None), b"4.3.2.1.sbl-xbl.spamhaus.org".to_vec());
        assert_eq!(map(&op, b"example.com", None), b"example.com.sbl-xbl.spamhaus.org".to_vec());
        let op = Rbl::new(Param::from_text("dnsbl.httpbl.org"));
        // httpbl.org needs SecHttpBlKey.
        assert!(map(&op, b"1.2.3.4", None).is_empty());
        assert_eq!(map(&op, b"1.2.3.4", Some("abcdefghijkl")), b"abcdefghijkl.4.3.2.1.dnsbl.httpbl.org".to_vec());
    }

    /// Only answers in 127.0.0.0/8 are listings, and the error codes of
    /// uribl.com and spamhaus.org are not (through a public resolver,
    /// uribl.com answers 127.0.0.1 to every query).
    #[test]
    fn refusals_and_foreign_answers_are_not_listings() {
        let read = |provider, a: [u8; 4]| read_answer(provider, Ipv4Addr::from(a));
        for provider in [RblProvider::Other, RblProvider::Httpbl, RblProvider::Uribl, RblProvider::Spamhaus] {
            assert!(read(provider, [10, 0, 0, 1]).is_err(), "{provider:?}");
            assert!(read(provider, [93, 184, 216, 34]).is_err(), "{provider:?}");
        }
        assert_eq!(read(RblProvider::Uribl, [127, 0, 0, 1]), Err("uribl.com refused the query (127.0.0.1)"));
        assert!(read(RblProvider::Uribl, [127, 0, 0, 255]).is_err());
        for code in [252, 253, 254, 255] {
            assert!(read(RblProvider::Spamhaus, [127, 255, 255, code]).is_err());
        }
    }

    #[test]
    fn listings_and_their_log_text() {
        let read = |provider, a: [u8; 4]| read_answer(provider, Ipv4Addr::from(a)).unwrap();
        assert_eq!(read(RblProvider::Other, [127, 0, 0, 2]), (2, ".".to_string()));
        assert_eq!(read(RblProvider::Uribl, [127, 0, 0, 2]).1, " (BLACK).");
        assert_eq!(read(RblProvider::Uribl, [127, 0, 0, 6]).1, " (BLACK,GREY).");
        assert_eq!(read(RblProvider::Uribl, [127, 0, 0, 14]).1, " (BLACK,GREY,RED).");
        assert_eq!(read(RblProvider::Spamhaus, [127, 0, 0, 2]).1, " (Static UBE sources).");
        assert_eq!(read(RblProvider::Spamhaus, [127, 0, 0, 10]).1, " (Delivering unauthenticated SMTP email).");
        assert_eq!(
            read(RblProvider::Httpbl, [127, 3, 20, 1]).1,
            " (3 days since last activity, threat score 20, Suspicious IP)."
        );
        assert_eq!(
            read(RblProvider::Httpbl, [127, 1, 0, 9]).1,
            " (1 days since last activity, threat score 0, unknown type)."
        );
    }
}
