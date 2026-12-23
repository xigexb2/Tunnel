//! The identifier of the machine (the `server_id` of the JSON audit log,
//! the `ModSec-unique-id` header of the HTTPS client): the SHA-1 hex digest
//! of the first ethernet MAC address followed by the machine name. (Not the
//! `UNIQUE_ID` of a transaction.)

use std::sync::OnceLock;

use crate::utils::hash::sha1_hex;

/// The identifier of the machine, computed once per process.
pub fn server_id() -> &'static str {
    static SERVER_ID: OnceLock<String> = OnceLock::new();
    SERVER_ID.get_or_init(|| sha1_hex((mac_address() + &machine_name()).as_bytes()))
}

/// The machine name: the `uname` node name.
#[cfg(not(windows))]
fn machine_name() -> String {
    String::from_utf8_lossy(rustix::system::uname().nodename().to_bytes()).into_owned()
}

#[cfg(windows)]
fn machine_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// The hardware address of the first interface with an IPv4 address
/// whose hardware address does not start with three zero bytes, as
/// `xx:xx:xx:xx:xx:xx`, or an empty string.
///
/// The interfaces are taken from `getifaddrs`, in the order it gives
/// them. Those with an IPv4 address are the ones the `SIOCGIFCONF`
/// ioctl lists, in the same order.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn mac_address() -> String {
    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return String::new();
    };
    let addrs: Vec<_> = addrs.collect();
    let hardware = |name: &str| {
        addrs.iter().filter(|a| a.interface_name == name).find_map(|a| a.address.as_ref()?.as_link_addr()?.addr())
    };
    addrs
        .iter()
        .filter(|a| a.address.as_ref().is_some_and(|ad| ad.as_sockaddr_in().is_some()))
        .filter_map(|a| hardware(&a.interface_name))
        .find(|d| d[..3] != [0, 0, 0])
        .map(|d| format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", d[0], d[1], d[2], d[3], d[4], d[5]))
        .unwrap_or_default()
}

/// The MAC address on the other platforms: none is looked up, and
/// the string is empty.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn mac_address() -> String {
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_id_is_stable_sha1_hex() {
        let a = server_id();
        assert_eq!(a.len(), 40);
        assert!(a.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        assert_eq!(a, server_id());
        let expected = sha1_hex((mac_address() + &machine_name()).as_bytes());
        assert_eq!(a, expected);
    }

    #[test]
    fn mac_address_format() {
        let mac = mac_address();
        if !mac.is_empty() {
            // `xx:xx:xx:xx:xx:xx`
            assert_eq!(mac.len(), 17);
            assert_eq!(mac.matches(':').count(), 5);
        }
    }
}
