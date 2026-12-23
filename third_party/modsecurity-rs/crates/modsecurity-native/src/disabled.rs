//! What the callers of a library name, in a build without it.

/// libxml2 (feature `libxml2`): there is no document.
pub mod libxml2 {
    /// A parsed document: there is none in this build.
    #[derive(Debug)]
    pub enum Document {}

    /// Why an XPath expression gave no result.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum XPathError {
        Context,
        Namespace(usize),
        Eval,
    }

    impl Document {
        pub fn xpath(&self, _expr: &[u8], _namespaces: &[(&[u8], &[u8])]) -> Result<Vec<Vec<u8>>, XPathError> {
            match *self {}
        }
    }

    pub fn init_parser() {}
}
