//! The `@ipMatchFromFile` (`@ipMatchF`) operator: `@ipMatch` with the
//! entries read from a local file or an `https://` resource.

use crate::ip_match::IpMatch;
use crate::ip_set::IpSet;
use crate::{Param, Resources};

impl IpMatch {
    /// `@ipMatchFromFile`: reads the entries of the file or URL `param`
    /// names; `file` is the configuration file of the rule.
    pub fn from_file(param: Param, file: &str, resources: &dyn Resources) -> Result<Self, String> {
        let name = param.literal_lossy();
        let mut tree = IpSet::new();

        if name.starts_with("https://") {
            let content = resources.download(&name)?;
            tree.add_from_buffer(&content)?;
        } else {
            let lookup = resources.find(&name, file);
            let Some(resf) = lookup.path else {
                return Err(lookup.looked_at);
            };
            tree.add_from_file(&resf)?;
        }

        Ok(IpMatch::with_set("IpMatchFromFile", param, tree))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{LocalFiles, eval};

    #[test]
    fn from_file() {
        let config = format!("{}/test/test-cases/regression/x.json", concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let op = IpMatch::from_file(Param::from_text("../data/ipMatchFromFile.txt"), &config, &LocalFiles).unwrap();
        assert!(eval(&op, b"200.249.12.31"));
        assert!(eval(&op, b"::1"));
        assert!(!eval(&op, b"200.249.12.32"));

        // A missing file fails with the places the resources looked at.
        let param = Param::from_text("file-not-found.txt");
        let error = IpMatch::from_file(param, "operator-ipMatchFromFile.json", &LocalFiles).unwrap_err();
        assert!(error.starts_with("Looking at: 'file-not-found.txt'"), "{error}");
    }
}
