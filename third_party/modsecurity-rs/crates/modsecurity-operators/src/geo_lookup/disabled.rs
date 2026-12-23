//! The databases of a build without the `maxmind` feature: none can be
//! opened.

use crate::Context;

/// An open geolocation database: there is none in this build.
#[derive(Debug)]
pub enum GeoDb {}

impl GeoDb {
    /// Fails: no library reads it.
    pub fn open(file_path: &str) -> Result<GeoDb, String> {
        Err(format!("Can't open:  {}. Support enabled for:.", file_path))
    }

    pub fn lookup(&self, _target: &[u8], _cx: &mut dyn Context) -> bool {
        match *self {}
    }
}

#[cfg(test)]
mod tests {
    use super::GeoDb;

    #[test]
    fn no_database_is_opened() {
        assert_eq!(GeoDb::open("/db.mmdb").unwrap_err(), "Can't open:  /db.mmdb. Support enabled for:.");
    }
}
