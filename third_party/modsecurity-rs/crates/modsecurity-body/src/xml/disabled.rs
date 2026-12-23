//! The processor of a build without the `libxml2` feature.

use modsecurity_native::libxml2::Document;
use modsecurity_types::ms_dbg;

use super::{Context, Settings};

/// The XML body of a transaction, which was not parsed.
#[derive(Debug)]
pub struct Xml;

impl Xml {
    /// There is no document.
    pub fn document(&self) -> Option<&Document> {
        None
    }

    pub fn well_formed(&self) -> bool {
        false
    }

    /// Fails: without the library the body cannot be read, and a body that
    /// was not read is an error like one that is not well-formed. Left
    /// unsaid, every XML body would pass the rules unseen (an empty one
    /// too, which libxml2 refuses as a document).
    pub fn parse(cx: &mut dyn Context, _settings: Settings, _body: &[u8]) -> (Self, Result<(), String>) {
        let reason = "XML support was not enabled";
        ms_dbg!(cx, 2, "XML parsing error: {}, the request body was not parsed", reason);
        (Xml, Err(reason.to_string()))
    }
}
