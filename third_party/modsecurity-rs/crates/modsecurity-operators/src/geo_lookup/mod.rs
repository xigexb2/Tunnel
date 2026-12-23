//! `@geoLookup`, and the databases it reads ([`GeoDb`]): the geolocation
//! one of `SecGeoLookupDb` and the autonomous systems one of
//! `SecAsnLookupDb`.
//!
//! Whoever loads the configuration owns the database and hands it to the
//! operator through [`Context::geo_db`]: the ModSecurity engine keeps one
//! per rule set. MaxMind databases are read with the `maxminddb` crate
//! when the `maxmind` feature is enabled; without it no database can be
//! opened and the operator never matches.

use crate::{Context, Operator, ms_dbg};

#[cfg(not(feature = "maxmind"))]
mod disabled;
#[cfg(feature = "maxmind")]
mod maxmind;

#[cfg(not(feature = "maxmind"))]
pub use self::disabled::GeoDb;
#[cfg(feature = "maxmind")]
pub use self::maxmind::GeoDb;

/// Why this build has no `@geoLookup`, when it has none.
pub const UNAVAILABLE: Option<&str> = if cfg!(feature = "maxmind") {
    None
} else {
    Some("This version of ModSecurity was not compiled with GeoIP or MaxMind support.")
};

/// `@geoLookup`: fills the `GEO` collection with what the databases of
/// `SecGeoLookupDb` and `SecAsnLookupDb` know about the address; matches
/// when one of them knows it.
#[derive(Debug, Default)]
pub struct GeoLookup;

impl Operator for GeoLookup {
    fn name(&self) -> &'static str {
        "GeoLookup"
    }

    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        let (geo, asn) = (cx.geo_db(), cx.asn_db());
        if geo.is_none() && asn.is_none() {
            ms_dbg!(cx, 4, "Database is not open. Use: SecGeoLookupDb directive.");
            return false;
        }
        // Both are looked up: each fills what it knows.
        let found_geo = geo.is_some_and(|db| db.lookup(input, cx));
        let found_asn = asn.is_some_and(|db| db.lookup(input, cx));
        found_geo || found_asn
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestContext;

    /// Without `SecGeoLookupDb` nothing is found.
    #[test]
    fn without_a_database() {
        let op = GeoLookup;
        assert_eq!((op.name(), op.param().is_none()), ("GeoLookup", true));
        assert!(!op.evaluate(&mut TestContext::default(), b"200.249.12.31"));
    }
}
