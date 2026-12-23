//! `xmlns:prefix=uri` — declares an XML namespace for the `XML`
//! variable's XPath expressions (read by that variable).

use crate::actions::action::Action;

#[derive(Debug)]
pub struct XmlNs {
    scope: String,
    href: String,
}

impl XmlNs {
    /// The payload is `<prefix>=<href>`.
    pub fn new(payload: &str) -> Result<Self, String> {
        let Some((scope, href)) = payload.split_once('=') else {
            return Err("XMLS: Bad format, missing equals sign.".to_string());
        };
        if href.is_empty() || scope.is_empty() {
            return Err("XMLS: XMLNS is invalid. Expecting a name=value format.".to_string());
        }
        let mut href = href.to_string();
        if href.starts_with('\'') && href.len() > 3 {
            href.remove(0);
            href.pop();
        }
        if !has_scheme(&href) {
            return Err(format!("XMLS: Missing xmlns href for prefix: `{}'.", href));
        }
        Ok(XmlNs { scope: scope.to_string(), href })
    }
}

/// Whether `href` is written as a URI: a scheme (RFC 3986: a letter, then
/// letters, digits, `+`, `-` or `.`), a `:` and something after it, as
/// `http://example.com/ns`, `https://example.com/ns` or `urn:example:ns`.
/// A namespace name is any URI; what has no scheme (`example.com/ns`) is
/// refused, as the regression test `action-xmlns.json` expects.
fn has_scheme(href: &str) -> bool {
    let Some((scheme, rest)) = href.split_once(':') else {
        return false;
    };
    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        && !rest.is_empty()
}

impl Action for XmlNs {
    fn name(&self) -> &'static str {
        "xmlns"
    }
}

impl XmlNs {
    /// The `(prefix, href)` the `XML` variable registers.
    pub fn namespace(&self) -> (&str, &str) {
        (&self.scope, &self.href)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ns(p: &str) -> Result<(String, String), String> {
        XmlNs::new(p).map(|a| (a.scope, a.href))
    }

    #[test]
    fn init() {
        assert_eq!(
            ns("soap=http://schemas.xmlsoap.org/soap/envelope/"),
            Ok(("soap".into(), "http://schemas.xmlsoap.org/soap/envelope/".into()))
        );
        assert_eq!(ns("a='http://x'"), Ok(("a".into(), "http://x".into())));
        assert_eq!(ns("soap"), Err("XMLS: Bad format, missing equals sign.".into()));
        assert_eq!(ns("=http://x"), Err("XMLS: XMLNS is invalid. Expecting a name=value format.".into()));
        assert_eq!(ns("a="), Err("XMLS: XMLNS is invalid. Expecting a name=value format.".into()));
    }

    /// A namespace name is any URI, not only an `http://` one.
    #[test]
    fn any_uri_is_a_namespace() {
        assert_eq!(ns("a=https://x"), Ok(("a".into(), "https://x".into())));
        assert_eq!(ns("a=urn:example:ns"), Ok(("a".into(), "urn:example:ns".into())));
        assert_eq!(ns("a='urn:example:ns'"), Ok(("a".into(), "urn:example:ns".into())));
        assert_eq!(ns("d=DAV:x"), Ok(("d".into(), "DAV:x".into())));
        // Not a URI: no scheme, an empty one, or nothing after it.
        for not_a_uri in ["example.com/ns", ":x", "urn:", "1a:x", "a b:x", "/a:b"] {
            assert_eq!(
                ns(&format!("a={not_a_uri}")),
                Err(format!("XMLS: Missing xmlns href for prefix: `{not_a_uri}'.")),
            );
        }
    }

    /// As written in a rule: the `:` of the URI is not the end of the
    /// action's name.
    #[test]
    fn a_rule_with_a_urn_namespace_loads() {
        let rule = |id: u32, ns: &str| format!("SecRule XML:/p:a \"@rx x\" \"id:{id},phase:2,pass,xmlns:{ns}\"");
        let mut rules = crate::rules_set::RulesBuilder::new();
        rules.load(&rule(1, "p=urn:example:ns")).unwrap();
        rules.load(&rule(2, "p=https://x/ns")).unwrap();
        assert!(rules.load(&rule(3, "p=example.com/ns")).is_err());
    }
}
