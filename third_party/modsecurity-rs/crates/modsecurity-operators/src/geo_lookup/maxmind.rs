//! The databases, read with the `maxminddb` crate.

use crate::{Context, ms_dbg};

/// An open geolocation database.
#[derive(Debug)]
pub struct GeoDb {
    reader: maxminddb::Reader<Vec<u8>>,
}

impl GeoDb {
    /// Opens the database at `file_path`.
    pub fn open(file_path: &str) -> Result<GeoDb, String> {
        match maxminddb::Reader::open_readfile(file_path) {
            Ok(reader) => Ok(GeoDb { reader }),
            Err(e) => Err(format!(
                "Can't open:  {}. Support enabled for: libMaxMind. libMaxMind: Can't open: {}.",
                file_path,
                mmdb_open_strerror(&e)
            )),
        }
    }

    /// Looks `target` (an address) up and gives what the database knows
    /// about it to `cx` ([`Context::set_geo`]); whether it was found.
    pub fn lookup(&self, target: &[u8], cx: &mut dyn Context) -> bool {
        lookup(&self.reader, target, cx)
    }
}

/// `MMDB_strerror` of the status `MMDB_open` would have returned.
fn mmdb_open_strerror(e: &maxminddb::MaxMindDbError) -> &'static str {
    match e {
        maxminddb::MaxMindDbError::Io(_) => "Error opening the specified MaxMind DB file",
        maxminddb::MaxMindDbError::InvalidDatabase { .. } => "The MaxMind DB file contains invalid metadata",
        _ => {
            "The MaxMind DB file is in a format this library can't handle (unknown record size or binary format version)"
        }
    }
}

/// The address `target` is: an IPv4 address in dotted decimal or an IPv6
/// address, and nothing else.
fn parse_address(target: &[u8]) -> Option<std::net::IpAddr> {
    std::str::from_utf8(target).ok()?.parse().ok()
}

fn lookup(reader: &maxminddb::Reader<Vec<u8>>, target: &[u8], cx: &mut dyn Context) -> bool {
    use maxminddb::PathElement::Key;

    let Some(ip) = parse_address(target) else {
        ms_dbg!(cx, 4, "MaxMind: not an IP address: {}", String::from_utf8_lossy(target));
        return false;
    };

    if ip.is_ipv6() && reader.metadata().ip_version == 4 {
        ms_dbg!(
            cx,
            4,
            "MaxMind: Got an error from libmaxminddb: You attempted to look up an IPv6 address in an IPv4-only database"
        );
        return false;
    }

    let r = match reader.lookup(ip) {
        Ok(r) => r,
        Err(_) => {
            ms_dbg!(cx, 4, "MaxMind: Got an error from libmaxminddb: The MaxMind DB file's search tree is corrupt");
            return false;
        }
    };

    if !r.has_data() {
        return false;
    }

    let strings: [(&[u8], &[maxminddb::PathElement<'_>]); 5] = [
        (b"COUNTRY_CODE", &[Key("country"), Key("iso_code")]),
        (b"COUNTRY_NAME", &[Key("country"), Key("names"), Key("en")]),
        (b"COUNTRY_CONTINENT", &[Key("continent"), Key("names"), Key("en")]),
        (b"CITY", &[Key("city"), Key("names"), Key("en")]),
        (b"POSTAL_CODE", &[Key("postal"), Key("code")]),
    ];
    for (name, path) in strings {
        if let Ok(Some(v)) = r.decode_path::<String>(path) {
            cx.set_geo(name, v.as_bytes());
        }
    }

    // A database of autonomous systems (GeoLite2-ASN, GeoIP2-ISP): the
    // number in decimal, as `@eq` and `@within` take it.
    if let Ok(Some(v)) = r.decode_path::<u32>(&[Key("autonomous_system_number")]) {
        cx.set_geo(b"ASN", v.to_string().as_bytes());
    }
    if let Ok(Some(v)) = r.decode_path::<String>(&[Key("autonomous_system_organization")]) {
        cx.set_geo(b"ASN_ORG", v.as_bytes());
    }

    let doubles: [(&[u8], &[maxminddb::PathElement<'_>]); 2] =
        [(b"LATITUDE", &[Key("location"), Key("latitude")]), (b"LONGITUDE", &[Key("location"), Key("longitude")])];
    for (name, path) in doubles {
        if let Ok(Some(v)) = r.decode_path::<f64>(path) {
            // Six digits after the decimal point.
            cx.set_geo(name, format!("{:.6}", v).as_bytes());
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::super::GeoLookup;
    use super::*;
    use crate::Operator;
    use crate::test_support::TestContext;

    const CITY_DB: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/test-cases/data/GeoIP2-City-Test.mmdb");

    #[test]
    fn open_and_lookup() {
        assert_eq!(
            GeoDb::open("/nonexistent/db.mmdb").unwrap_err(),
            "Can't open:  /nonexistent/db.mmdb. Support enabled for: libMaxMind. \
             libMaxMind: Can't open: Error opening the specified MaxMind DB file."
        );

        let g = GeoDb::open(CITY_DB).unwrap();
        let mut cx = TestContext::default();
        assert!(g.lookup(b"200.249.12.31", &mut cx));
        let get = |k: &[u8]| cx.geo.iter().find(|(name, _)| name == k).map(|(_, v)| v.clone());
        assert_eq!(get(b"COUNTRY_NAME"), Some(b"Brazil".to_vec()));
        assert_eq!(get(b"COUNTRY_CODE"), Some(b"BR".to_vec()));

        let mut cx = TestContext::default();
        assert!(!g.lookup(b"www.modsecurity.org", &mut cx));
        assert!(!g.lookup(b"127.0.0.1", &mut cx));
        assert!(cx.geo.is_empty());
    }

    /// The operator asks its context for the database.
    #[test]
    fn the_operator() {
        let geo_db = Some(std::sync::Arc::new(GeoDb::open(CITY_DB).unwrap()));
        let mut cx = TestContext { geo_db, ..Default::default() };
        assert!(GeoLookup.evaluate(&mut cx, b"200.249.12.31"));
        assert!(cx.geo.contains(&(b"COUNTRY_CODE".to_vec(), b"BR".to_vec())));
        assert!(!GeoLookup.evaluate(&mut cx, b"127.0.0.1"));
    }

    /// With the database of `SecAsnLookupDb`, alone or beside the one of
    /// `SecGeoLookupDb`: each fills what it knows, and the operator
    /// matches when one of them knows the address.
    #[test]
    fn the_asn_database() {
        let data = |file: &str| format!("{}/../../test/test-cases/data/{file}", env!("CARGO_MANIFEST_DIR"));
        let open = |file: &str| Some(std::sync::Arc::new(GeoDb::open(&data(file)).unwrap()));
        let op = GeoLookup;
        let entries = |cx: &TestContext| {
            let mut entries: Vec<(String, String)> = cx
                .geo
                .iter()
                .map(|(k, v)| (String::from_utf8(k.clone()).unwrap(), String::from_utf8(v.clone()).unwrap()))
                .collect();
            entries.sort();
            entries
        };
        let pair = |k: &str, v: &str| (k.to_string(), v.to_string());

        let mut cx = TestContext { asn_db: open("GeoLite2-ASN-Test.mmdb"), ..Default::default() };
        assert!(op.evaluate(&mut cx, b"1.0.0.1"));
        assert_eq!(entries(&cx), [pair("ASN", "15169"), pair("ASN_ORG", "Google Inc.")]);
        let mut cx = TestContext { asn_db: open("GeoLite2-ASN-Test.mmdb"), ..Default::default() };
        assert!(op.evaluate(&mut cx, b"12.81.96.1"));
        assert_eq!(entries(&cx), [pair("ASN", "7018")]);
        assert!(!op.evaluate(&mut cx, b"127.0.0.1"));

        // Both: one address in each database only.
        let both = || TestContext {
            geo_db: open("GeoIP2-City-Test.mmdb"),
            asn_db: open("GeoLite2-ASN-Test.mmdb"),
            ..Default::default()
        };
        let mut cx = both();
        assert!(op.evaluate(&mut cx, b"81.128.0.1"));
        assert_eq!(entries(&cx), [pair("ASN", "2856"), pair("ASN_ORG", "BTnet UK Regional network")]);
        let mut cx = both();
        assert!(op.evaluate(&mut cx, b"200.249.12.31"));
        assert!(entries(&cx).contains(&pair("COUNTRY_CODE", "BR")));
        assert!(!entries(&cx).iter().any(|(k, _)| k.starts_with("ASN")));
        assert!(!op.evaluate(&mut both(), b"10.0.0.1"));
    }

    /// An address is what `IpAddr` parses: the forms `inet_aton` also
    /// reads (`1.2.3`, `0x7f.1`, a leading zero) and a zone are not one.
    #[test]
    fn addresses() {
        assert_eq!(parse_address(b"127.0.0.1"), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(parse_address(b"::1"), Some("::1".parse().unwrap()));
        for not_one in
            [&b"www.modsecurity.org"[..], b"1.2.3.4.5", b"1.2.3", b"0x7f.1", b"fe80::1%lo", b"1.2.3.4\xff", b""]
        {
            assert_eq!(parse_address(not_one), None, "{not_one:?}");
        }
    }
}
