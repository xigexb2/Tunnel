/// Without the `libxml2` feature an XML body is an error, also an empty
/// one, and the operators that validate a document match.
#[cfg(any(not(feature = "libxml2"), windows))]
#[test]
fn an_xml_body_without_libxml2() {
    use super::multipart::test_support::{new_rules, run};
    use crate::transaction::BodyProcessor;

    let mut rules = new_rules();
    rules
        .load(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecRule XML \"@validateDTD x.dtd\" \"id:1,phase:2,pass,setvar:tx.dtd=1\"\n\
             SecRule XML \"@validateSchema x.xsd\" \"id:2,phase:2,pass,setvar:tx.schema=1\"\n\
             SecRule XML:/a \"@rx .\" \"id:3,phase:2,pass,setvar:tx.xpath=1\"\n",
        )
        .unwrap();
    let rules = rules.build();
    let ms = crate::ModSecurity::new();
    for body in [&b"<a>b</a>"[..], b""] {
        let t = run(&ms, &rules, &[(b"Content-Type", b"text/xml")], body, Some(BodyProcessor::Xml));
        assert_eq!(t.vars.reqbody_error.value(), b"1");
        assert_eq!(t.vars.reqbody_error_msg.value(), b"XML parsing error: XML support was not enabled");
        let matched = [&b"dtd"[..], b"schema", b"xpath"].map(|key| t.tx_var(key).is_some());
        assert_eq!(matched, [true, true, false]);
    }
}

#[cfg(all(feature = "libxml2", not(windows)))]
mod tests {
    use crate::actions::rule_action::RuleAction;
    use crate::actions::xmlns::XmlNs;
    use crate::instance::ModSecurity;
    use crate::operators::operator::Operator;
    use crate::rules_set::properties::ParseXmlIntoArgs;
    use crate::transaction::body::tests::multipart::test_support::{log, new_rules, run};
    use crate::transaction::{BodyProcessor, Transaction};
    use crate::variables::variable_value::VariableValue;
    use crate::variables::{WrittenKey, new_variable};

    const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/test-cases/data/");

    fn xml<'a>(ms: &'a ModSecurity, rules: &'a crate::rules_set::Rules, body: &[u8]) -> Transaction<'a> {
        run(ms, rules, &[(b"Content-Type", b"text/xml")], body, Some(BodyProcessor::Xml))
    }

    fn xpath(t: &Transaction<'_>, expr: &str, ns: Option<(&str, &str)>) -> Vec<String> {
        let mut actions: Vec<RuleAction> = Vec::new();
        if let Some((scope, href)) = ns {
            let x = XmlNs::new(&format!("{scope}={href}")).unwrap();
            actions.push(RuleAction::from(x));
        }
        let rule = crate::test_support::rule(actions);
        let v = new_variable("XML", WrittenKey::Name(expr.to_string())).unwrap();
        let mut l: Vec<VariableValue> = Vec::new();
        v.evaluate(t, Some(&rule), &mut l);
        l.iter()
            .map(|v| {
                assert_eq!(v.key(), format!("XML:{}", expr).as_bytes());
                String::from_utf8_lossy(v.value()).into_owned()
            })
            .collect()
    }

    #[test]
    fn document_and_xpath() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let rules = rules.build();
        let t = xml(&ms, &rules, br#"<a xmlns:p="http://x/ns"><p:b>1</p:b><p:b>2</p:b><c>3</c></a>"#);
        assert_eq!(t.vars.reqbody_error.value(), b"0");
        assert_eq!(xpath(&t, "/a/p:b", Some(("p", "http://x/ns"))), ["1", "2"]);
        assert_eq!(xpath(&t, "/a/c", None), ["3"]);
        assert!(xpath(&t, "count(/a/c)", None).is_empty());
        assert!(xpath(&t, "/a/q:b", None).is_empty());
        let l = log(&rules);
        assert!(l.iter().any(|m| m == "XML: Parsing complete (well_formed 1)."));
        assert!(l.iter().any(|m| m == "Registered XML namespace href \"http://x/ns\" prefix \"p\""));
        assert!(l.iter().any(|m| m == "XML: Unable to evaluate xpath expression."));
        assert!(!l.iter().any(|m| m.starts_with("XML: SecParseXmlIntoArgs")));

        // XML (no element) is the whole tree, keyed by its empty name.
        let mut l = Vec::new();
        new_variable("XML", WrittenKey::None).unwrap().evaluate(&t, None, &mut l);
        assert_eq!(l[0].key(), b"");
        assert_eq!(l[0].value(), b"[XML document tree]");
    }

    /// A namespace whose name is not an `http://` URI is selected too.
    #[test]
    fn xpath_with_a_urn_namespace() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let rules = rules.build();
        let t = xml(&ms, &rules, br#"<a xmlns:p="urn:example:ns" xmlns:s="https://x/ns"><p:b>1</p:b><s:c>2</s:c></a>"#);
        assert_eq!(xpath(&t, "/a/p:b", Some(("p", "urn:example:ns"))), ["1"]);
        assert_eq!(xpath(&t, "/a/s:c", Some(("s", "https://x/ns"))), ["2"]);
    }

    #[test]
    fn malformed_document() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let rules = rules.build();
        let t = xml(&ms, &rules, b"<a><b></a>");
        assert_eq!(t.vars.reqbody_error_msg.value(), b"XML parsing error: XML: Failed to parse document.");
        assert_eq!(t.vars.reqbody_processor_error.value(), b"1");
        // the (partial) document is kept
        assert!(t.body.xml.as_ref().unwrap().document().is_some());
        assert!(!t.body.xml.as_ref().unwrap().well_formed());
    }

    #[test]
    fn parse_into_args() {
        let body = br#"<a x="1"><b>t1</b><c><d>t2</d><d>&amp;</d></c>tail<e/></a>"#;
        for mode in [Some(ParseXmlIntoArgs::On), Some(ParseXmlIntoArgs::OnlyArgs)] {
            let ms = ModSecurity::new();
            let mut rules = new_rules();
            rules.properties.settings.parse_xml_into_args = mode;
            let rules = rules.build();
            let t = xml(&ms, &rules, body);
            let mut l = Vec::new();
            t.vars.args.resolve(&mut l);
            let mut a: Vec<(String, String)> = l
                .iter()
                .map(|v| {
                    (String::from_utf8_lossy(v.key()).into_owned(), String::from_utf8_lossy(v.value()).into_owned())
                })
                .collect();
            a.sort();
            assert_eq!(
                a,
                [
                    ("xml.a".to_string(), "tail".to_string()),
                    ("xml.a.@x".to_string(), "1".to_string()),
                    ("xml.a.b".to_string(), "t1".to_string()),
                    ("xml.a.c.d".to_string(), "&".to_string()),
                    ("xml.a.c.d".to_string(), "t2".to_string()),
                    ("xml.a.e".to_string(), "".to_string()),
                ]
            );
            assert_eq!(t.vars.reqbody_error.value(), b"0");
            // OnlyArgs: no document
            assert_eq!(t.body.xml.as_ref().unwrap().document().is_some(), mode == Some(ParseXmlIntoArgs::On));
        }

        // SecArgumentsLimit stops the SAX parser
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.parse_xml_into_args = Some(ParseXmlIntoArgs::On);
        rules.properties.settings.arguments_limit = Some(2);
        let rules = rules.build();
        let t = xml(&ms, &rules, b"<a><b>1</b><b>2</b><b>3</b><b>4</b></a>");
        assert_eq!(t.vars.args.len(), 2);
        assert_eq!(t.vars.reqbody_error_msg.value(), b"XML parsing error: XML: Failed to parse document for ARGS.");
    }

    /// Long element names repeated in the name of every argument below
    /// them: the arguments stop at their allowance (8 times the body, and
    /// 64 KiB) with a request body processor error.
    #[test]
    fn arguments_over_their_allowance() {
        let (a, b) = ("a".repeat(1_000), "b".repeat(1_000));
        let body = format!("<{a}><{b}>{}</{b}></{a}>", "<v/>".repeat(100));
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.parse_xml_into_args = Some(ParseXmlIntoArgs::OnlyArgs);
        let rules = rules.build();
        let t = xml(&ms, &rules, body.as_bytes());
        let error = "XML: Argument names and values exceed the limit of 65536 bytes for a 4410 byte request body";
        assert_eq!(t.vars.reqbody_error.value(), b"1");
        assert_eq!(t.vars.reqbody_processor_error.value(), b"1");
        assert_eq!(t.vars.reqbody_processor_error_msg.value(), format!("XML parsing error: {error}").as_bytes());
        assert_eq!(t.vars.args.len(), 32);
        assert!(log(&rules).iter().any(|m| m == error));
    }

    /// A body whose document type declaration has an internal subset is
    /// an error, and nothing of it reaches the rules: an entity declared
    /// there would say `attack` to the application and nothing to a rule.
    #[test]
    fn internal_subset() {
        let body = br#"<!DOCTYPE a [<!ENTITY e "attack">]><a><b>&e;</b><c>seen</c></a>"#;
        for mode in [None, Some(ParseXmlIntoArgs::On), Some(ParseXmlIntoArgs::OnlyArgs)] {
            let ms = ModSecurity::new();
            let mut rules = new_rules();
            rules.properties.settings.parse_xml_into_args = mode;
            let rules = rules.build();
            let t = xml(&ms, &rules, body);
            assert_eq!(t.vars.reqbody_error.value(), b"1");
            assert_eq!(t.vars.reqbody_processor_error.value(), b"1");
            assert_eq!(
                t.vars.reqbody_error_msg.value(),
                b"XML parsing error: XML: DTD internal subset is not allowed."
            );
            assert_eq!(t.vars.args.len(), 0);
            assert!(xpath(&t, "//*", None).is_empty());
            assert!(!t.body.xml.as_ref().unwrap().well_formed());
            assert!(log(&rules).iter().any(|m| m == "XML: DTD internal subset is not allowed."));
        }
    }

    /// A body declared as XML 1.1 is an error, and `XML` has nothing of
    /// it: libxml2 read it by the rules of XML 1.0.
    #[test]
    fn unsupported_version() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let rules = rules.build();
        let t = xml(&ms, &rules, br#"<?xml version="1.1"?><a><b>attack</b></a>"#);
        assert_eq!(t.vars.reqbody_error.value(), b"1");
        assert_eq!(t.vars.reqbody_processor_error.value(), b"1");
        assert_eq!(
            t.vars.reqbody_error_msg.value(),
            b"XML parsing error: XML: Unsupported XML version (only 1.0 is accepted)."
        );
        assert!(xpath(&t, "//*", None).is_empty());
        assert!(t.body.xml.as_ref().unwrap().document().is_none());
        let l = log(&rules);
        assert!(l.iter().any(|m| m == "XML: Parsing complete (well_formed 1)."));
        assert!(l.iter().any(|m| m == "XML: Unsupported XML version (only 1.0 is accepted)."));
    }

    /// A body in an encoding that gives the ASCII bytes another meaning is
    /// an error, and `XML` has nothing of it: libxml2 decoded it to a text
    /// that an application reading the bytes as they are does not get.
    #[test]
    fn unsupported_encoding() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let rules = rules.build();
        let t = xml(&ms, &rules, br#"<?xml version="1.0" encoding="KOI-7"?><a><b>attack</b></a>"#);
        assert_eq!(t.vars.reqbody_error.value(), b"1");
        assert_eq!(t.vars.reqbody_processor_error.value(), b"1");
        assert_eq!(t.vars.reqbody_error_msg.value(), b"XML parsing error: XML: Unsupported character encoding.");
        assert!(xpath(&t, "//*", None).is_empty());
        assert!(t.body.xml.as_ref().unwrap().document().is_none());

        let t = xml(&ms, &rules, b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a><b>caf\xE9</b></a>");
        assert_eq!(t.vars.reqbody_error.value(), b"0");
        assert_eq!(xpath(&t, "/a/b", None), ["caf\u{e9}"]);
    }

    /// A reference to an entity of an external subset, which is not
    /// loaded: the body is an error when its elements become arguments,
    /// since the text of the entity is in none; the arguments of the rest
    /// of the document are there for the rules.
    #[test]
    fn unresolved_entity() {
        let body = br#"<!DOCTYPE a SYSTEM "a.dtd"><a><b>attack&e;</b><c>seen</c></a>"#;
        for mode in [Some(ParseXmlIntoArgs::On), Some(ParseXmlIntoArgs::OnlyArgs)] {
            let ms = ModSecurity::new();
            let mut rules = new_rules();
            rules.properties.settings.parse_xml_into_args = mode;
            let rules = rules.build();
            let t = xml(&ms, &rules, body);
            assert_eq!(t.vars.reqbody_error.value(), b"1");
            assert_eq!(t.vars.reqbody_processor_error.value(), b"1");
            assert_eq!(
                t.vars.reqbody_error_msg.value(),
                b"XML parsing error: XML: Unresolved entity reference 'e' in document for ARGS."
            );
            assert_eq!(t.vars.args.resolve_first(b"xml.a.b").unwrap(), b"attack");
            assert_eq!(t.vars.args.resolve_first(b"xml.a.c").unwrap(), b"seen");
            if mode == Some(ParseXmlIntoArgs::On) {
                assert_eq!(xpath(&t, "/a/c", None), ["seen"]);
            }
        }
    }

    /// The documents libxml2 builds and leaves in a parser context are
    /// freed: the one of a parser that stopped at a document type
    /// declaration (C++ leaked the one holding a DTD's entities while
    /// parsing into ARGS), and the one of a parse abandoned before the
    /// end of the body. (A leak is seen under the sanitizer: replay
    /// `fuzz/regressions/body/` with the `body` fuzz target.)
    #[test]
    fn documents_left_in_contexts() {
        let body = br#"<?xml version="1.0"?><!DOCTYPE a [<!ENTITY js "Jo">]><a><b>&js;</b></a>"#;
        for mode in [Some(ParseXmlIntoArgs::On), Some(ParseXmlIntoArgs::OnlyArgs)] {
            let ms = ModSecurity::new();
            let mut rules = new_rules();
            rules.properties.settings.parse_xml_into_args = mode;
            let rules = rules.build();
            let t = xml(&ms, &rules, body);
            assert_eq!(
                t.vars.reqbody_error_msg.value(),
                b"XML parsing error: XML: DTD internal subset is not allowed."
            );
        }
        // Abandoned: the transaction ends before the body is complete.
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.parse_xml_into_args = Some(ParseXmlIntoArgs::On);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("200.249.12.31", 123, "200.249.12.31", 80);
        t.process_uri(b"/", b"POST", b"1.1");
        t.add_request_header(b"Content-Type", b"text/xml");
        t.process_request_headers();
        t.body.chosen = Some(BodyProcessor::Xml);
        t.append_request_body(&body[..60]);
        drop(t);
    }

    fn validate(op: &Operator, t: &mut Transaction<'_>) -> bool {
        crate::operators::operator::test_support::eval_in(op, t, b"")
    }

    /// `@validateDTD file`, as the engine builds it for a rule of `x.conf`.
    fn dtd_op(file: &str) -> Result<Operator, String> {
        crate::operators::operator::instantiate("validateDTD", file, "x.conf").unwrap()
    }

    /// `@validateSchema file`, as the engine builds it for a rule of
    /// `x.conf`.
    fn schema_op(file: &str) -> Result<Operator, String> {
        crate::operators::operator::instantiate("validateSchema", file, "x.conf").unwrap()
    }

    #[test]
    fn validate_dtd_and_schema() {
        let envelope = br#"<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE Envelope SYSTEM "SoapEnvelope.dtd">
<Envelope><Body><getInput><id type="string">12123</id></getInput></Body></Envelope>"#;
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.xml_external_entity = Some(true);
        let dtd_path = format!("{}SoapEnvelope.dtd", DATA);
        let dtd = dtd_op(&dtd_path).unwrap();
        let bad_dtd = dtd_op(&format!("{}SoapEnvelope-bad.dtd", DATA)).unwrap();
        let missing = dtd_op("missing.dtd");
        assert!(missing.unwrap_err().starts_with("XML: File not found: missing.dtd. Looking at:"));

        let rules = rules.build();
        let mut t = xml(&ms, &rules, envelope);
        assert!(!validate(&dtd, &mut t));
        assert!(validate(&bad_dtd, &mut t));
        let l = log(&rules);
        assert!(l.contains(&format!("XML: Successfully validated payload against DTD: {}", dtd_path)));
        assert!(l.iter().any(|m| m.starts_with("XML: Failed to load DTD: ")));

        let invalid = String::from_utf8_lossy(envelope).replace("Body>", "xBody>");
        let mut t = xml(&ms, &rules, invalid.as_bytes());
        assert!(validate(&dtd, &mut t));
        let l = log(&rules);
        assert!(l.contains(&"XML Error: No declaration for element xBody\n".to_string()), "{:?}", l);
        assert!(l.contains(&"XML: DTD validation failed.".to_string()));

        // Schema
        let soap = br#"<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><x/></soap:Body></soap:Envelope>"#;
        let xsd_path = format!("{}SoapEnvelope.xsd", DATA);
        let xsd = schema_op(&xsd_path).unwrap();
        let mut t = xml(&ms, &rules, soap);
        assert!(!validate(&xsd, &mut t), "{:?}", log(&rules));
        assert!(log(&rules).contains(&format!("XML: Successfully validated payload against Schema: {}", xsd_path)));
        let mut t = xml(&ms, &rules, String::from_utf8_lossy(soap).replace("Body>", "xBody>").as_bytes());
        assert!(validate(&xsd, &mut t));
        assert!(log(&rules).iter().any(|m| m.starts_with(
            "XML Error: Element '{http://schemas.xmlsoap.org/soap/envelope/}xBody': This element is not expected."
        )));

        let bad_xsd_path = format!("{}SoapEnvelope-bad.xsd", DATA);
        let bad_xsd = schema_op(&bad_xsd_path).unwrap();
        let mut t = xml(&ms, &rules, soap);
        assert!(validate(&bad_xsd, &mut t));
        assert!(log(&rules).contains(&format!(
            "XML: Failed to load Schema: {0}. XML Error: Failed to parse the XML resource '{0}'.\n",
            bad_xsd_path
        )));

        // not well formed / no document
        let mut t = xml(&ms, &rules, b"<a>");
        assert!(validate(&xsd, &mut t));
        assert!(validate(&dtd, &mut t));
        let l = log(&rules);
        assert!(l.contains(&"XML: Schema validation failed because content is not well formed.".to_string()));
        assert!(l.contains(&"XML: DTD validation failed because content is not well formed.".to_string()));
        let mut t = Transaction::new(&ms, &rules, None);
        assert!(validate(&xsd, &mut t));
        assert!(log(&rules).contains(&"XML document tree could not be found for schema validation.".to_string()));
    }

    #[test]
    fn external_entities() {
        let body = br#"<?xml version="1.0" encoding="UTF-8"?><bookstore><book>x</book></bookstore>"#;
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.xml_external_entity = Some(false);
        let dtd = dtd_op(&format!("{}SoapEnvelope.dtd", DATA)).unwrap();
        let rules = rules.build();
        let mut t = xml(&ms, &rules, body);
        // the DTD cannot be loaded either: the loader is libxml2-wide
        assert!(validate(&dtd, &mut t));
        assert!(log(&rules).iter().any(|m| m.starts_with("XML: Failed to load DTD: ")));
    }

    /// A DTD or schema is parsed once, by the first evaluation that can
    /// load it, and used by the next ones (the file is not read again);
    /// with `SecXMLExternalEntity Off` it still cannot be loaded.
    #[test]
    fn dtd_and_schema_are_parsed_once() {
        let soap = br#"<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><x/></soap:Body></soap:Envelope>"#;
        let envelope = br#"<?xml version="1.0" encoding="utf-8"?>
<Envelope><Body><getInput><id type="string">12123</id></getInput></Body></Envelope>"#;
        let directory = std::env::temp_dir().join(format!("modsec-xml-cache-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let xsd_path = directory.join("SoapEnvelope.xsd");
        let dtd_path = directory.join("SoapEnvelope.dtd");
        std::fs::copy(format!("{}SoapEnvelope.xsd", DATA), &xsd_path).unwrap();
        std::fs::copy(format!("{}SoapEnvelope.dtd", DATA), &dtd_path).unwrap();
        let xsd = schema_op(xsd_path.to_str().unwrap()).unwrap();
        let dtd = dtd_op(dtd_path.to_str().unwrap()).unwrap();

        let ms = ModSecurity::new();
        let mut on = new_rules();
        on.properties.settings.xml_external_entity = Some(true);
        let mut off = new_rules();
        off.properties.settings.xml_external_entity = Some(false);

        let on = on.build();
        let mut t = xml(&ms, &on, soap);
        assert!(!validate(&xsd, &mut t), "{:?}", log(&on));
        let mut t = xml(&ms, &on, envelope);
        assert!(!validate(&dtd, &mut t), "{:?}", log(&on));

        // Off: nothing is loaded, the kept ones are not used.
        let off = off.build();
        let mut t = xml(&ms, &off, soap);
        assert!(validate(&xsd, &mut t));
        assert!(log(&off).iter().any(|m| m.starts_with("XML: Failed to load Schema: ")), "{:?}", log(&off));
        let mut t = xml(&ms, &off, envelope);
        assert!(validate(&dtd, &mut t));
        assert!(log(&off).iter().any(|m| m.starts_with("XML: Failed to load DTD: ")));

        // On again: the kept ones, even without the files.
        std::fs::remove_dir_all(&directory).unwrap();
        let mut t = xml(&ms, &on, soap);
        assert!(!validate(&xsd, &mut t), "{:?}", log(&on));
        let mut t = xml(&ms, &on, envelope);
        assert!(!validate(&dtd, &mut t), "{:?}", log(&on));
    }
}
