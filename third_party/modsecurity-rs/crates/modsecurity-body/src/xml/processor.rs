//! The processor, with libxml2.

use modsecurity_codec::chars::to_hex_if_needed;
use modsecurity_native::libxml2::{self, Document, Element, Outcome, PushParser, SaxHandler, SaxParser};
use modsecurity_types::ms_dbg;

use super::{Context, ParseXmlIntoArgs, Settings, encoding};
use crate::budget::ArgumentBudget;

/// The error of a body whose document type declaration has an internal
/// subset.
const INTERNAL_SUBSET: &str = "XML: DTD internal subset is not allowed.";

/// The error of a body in an encoding that is not accepted (`encoding`).
const UNSUPPORTED_ENCODING: &str = "XML: Unsupported character encoding.";

/// The error of a body whose XML declaration gives another version than
/// 1.0.
const UNSUPPORTED_VERSION: &str = "XML: Unsupported XML version (only 1.0 is accepted).";

/// Whether libxml2 reads a document of this version as its version says:
/// libxml2 has the rules of XML 1.0 only, and applies them to a document
/// declared as 1.1 (or any other 1.x) too. In XML 1.1, U+0085 and U+2028
/// end a line and are white space; an application that reads the document
/// as 1.1 splits words where the rules see one. A document without an XML
/// declaration is 1.0.
fn version_is_supported(outcome: &Outcome) -> bool {
    outcome.version.as_deref().is_none_or(|version| version == b"1.0")
}

/// The error `message` of a body, which the debug log has too.
fn fail(cx: &dyn Context, message: &str) -> Result<(), String> {
    ms_dbg!(cx, 4, "{}", message);
    Err(message.to_string())
}

/// An element that is open.
struct Open {
    /// Where the path was before the element: where its name starts, or
    /// the dot before it.
    path_at: usize,
    /// Where the text of the element starts in the text of the open
    /// elements.
    text_at: usize,
    /// Whether it has a child element.
    has_child: bool,
}

/// The SAX handler that turns a document into `ARGS`: an argument for
/// each element without a child element (its text), for each element with
/// text next to its child elements (that text), and for each attribute
/// and namespace declaration (its value).
struct ArgsHandler<'a> {
    /// The transaction the arguments go to.
    cx: &'a mut dyn Context,
    /// The open elements, outermost first (libxml2 limits how deep they
    /// go).
    open: Vec<Open>,
    /// `xml.` and the names of the open elements, joined by dots.
    path: Vec<u8>,
    /// The text of the open elements, outermost first: the text of an
    /// element so far ends where the text of its open child starts.
    text: Vec<u8>,
    /// What is left of the allowance of the arguments of the body
    /// (`crate::budget`).
    budget: ArgumentBudget,
    /// The first entity that a reference named and the parser does not
    /// know: its text is missing from an argument.
    unresolved_entity: Option<Vec<u8>>,
}

impl<'a> ArgsHandler<'a> {
    /// For a body of `body_len` bytes.
    fn new(cx: &'a mut dyn Context, body_len: usize) -> Self {
        ArgsHandler {
            cx,
            open: Vec::new(),
            // The names start with the pseudo root 'xml'.
            path: b"xml.".to_vec(),
            text: Vec::new(),
            budget: ArgumentBudget::for_body(body_len),
            unresolved_entity: None,
        }
    }

    /// Gives the argument named by the path, with the text from `value_at`
    /// as its value. Returns `false` when parsing has to stop: the number
    /// of arguments reached the limit, or their names and values their
    /// allowance.
    fn add_argument(&mut self, value_at: usize) -> bool {
        let value = &self.text[value_at..];
        self.budget.charge(self.path.len(), value.len()) && self.cx.add_argument(&self.path, value)
    }

    /// Gives the argument of something the start tag of the innermost
    /// open element has: its name is the path, `.@` and `name`.
    fn add_tag_argument(&mut self, name: &[&[u8]], value: &[u8]) -> bool {
        let (path_at, text_at) = (self.path.len(), self.text.len());
        self.path.extend_from_slice(b".@");
        name.iter().for_each(|part| self.path.extend_from_slice(part));
        self.text.extend_from_slice(value);
        let keep_parsing = self.add_argument(text_at);
        self.path.truncate(path_at);
        self.text.truncate(text_at);
        keep_parsing
    }
}

/// Whether `text` is only the white space there is between two tags (line
/// ends, indentation).
fn is_blank(text: &[u8]) -> bool {
    text.iter().all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
}

impl SaxHandler for ArgsHandler<'_> {
    /// Opens the element: appends its name to the path, and gives an
    /// argument for each namespace declaration (`<path>.@xmlns` or
    /// `<path>.@xmlns:<prefix>`) and each attribute (`<path>.@<name>`, or
    /// `<path>.@<prefix>:<name>`) of its start tag: a parser that does not
    /// know namespaces reads the declarations as attributes too.
    fn start_element(&mut self, element: &Element<'_>) -> bool {
        let (path_at, text_at) = (self.path.len(), self.text.len());
        // The root element follows the dot of `xml.`; any other one
        // needs a dot of its own.
        if let Some(parent) = self.open.last_mut() {
            parent.has_child = true;
            self.path.push(b'.');
        }
        self.open.push(Open { path_at, text_at, has_child: false });
        self.path.extend_from_slice(element.name);
        for namespace in element.namespaces() {
            let keep_parsing = match namespace.prefix {
                Some(prefix) => self.add_tag_argument(&[b"xmlns:", prefix], namespace.uri),
                None => self.add_tag_argument(&[b"xmlns"], namespace.uri),
            };
            if !keep_parsing {
                return false;
            }
        }
        for attribute in element.attributes() {
            let keep_parsing = match attribute.prefix {
                Some(prefix) => self.add_tag_argument(&[prefix, b":", attribute.name], &attribute.value),
                None => self.add_tag_argument(&[attribute.name], &attribute.value),
            };
            if !keep_parsing {
                return false;
            }
        }
        true
    }

    /// Closes the innermost element. Its text is an argument when it has
    /// no child element, or when the text around its child elements is
    /// more than the white space between tags. Returns `false` when
    /// parsing has to stop.
    fn end_element(&mut self) -> bool {
        let Some(element) = self.open.pop() else {
            return true;
        };
        let is_argument = !element.has_child || !is_blank(&self.text[element.text_at..]);
        let keep_parsing = !is_argument || self.add_argument(element.text_at);
        self.path.truncate(element.path_at);
        self.text.truncate(element.text_at);
        keep_parsing
    }

    /// Text of the innermost open element. libxml2 may give it in several
    /// pieces (around multibyte characters, for instance), and an element
    /// has more of it after each child element.
    fn characters(&mut self, text: &[u8]) {
        self.text.extend_from_slice(text);
    }

    /// The parser goes on, so that the rest of the document is in the
    /// arguments; the body is an error once it is read.
    fn unresolved_entity(&mut self, name: &[u8]) {
        self.unresolved_entity.get_or_insert_with(|| name.to_vec());
    }
}

/// The XML body of a transaction, parsed: the document, unless only
/// `ARGS` were wanted.
#[derive(Debug, Default)]
pub struct Xml {
    doc: Option<Document>,
    well_formed: bool,
}

impl Xml {
    /// The parsed document.
    pub fn document(&self) -> Option<&Document> {
        self.doc.as_ref()
    }

    /// Whether the document is well formed.
    pub fn well_formed(&self) -> bool {
        self.well_formed
    }

    /// Parses `body`: builds the document (`XML`, `@validateDTD` and
    /// `@validateSchema` need it) unless `SecParseXmlIntoArgs` is
    /// `OnlyArgs`, and gives its text and attributes to `cx` as arguments
    /// when it is `On` or `OnlyArgs`. A document that is not well formed
    /// is kept, as far as it was read.
    pub fn parse(cx: &mut dyn Context, settings: Settings, body: &[u8]) -> (Self, Result<(), String>) {
        let mut xml = Xml::default();
        let result = xml.read(cx, settings, body);
        (xml, result)
    }

    /// Forgets a document that libxml2 built by reading the body another
    /// way than its application does (in an encoding that is not accepted,
    /// or by the rules of another version): the rules get none, and the
    /// operators that validate one say so.
    fn drop_document(&mut self) {
        self.doc = None;
        self.well_formed = false;
    }

    fn read(&mut self, cx: &mut dyn Context, settings: Settings, body: &[u8]) -> Result<(), String> {
        libxml2::allow_external_entities(settings.external_entities);
        let mode = settings.into_args;
        let into_args = matches!(mode, ParseXmlIntoArgs::On | ParseXmlIntoArgs::OnlyArgs);
        if into_args {
            ms_dbg!(cx, 9, "XML: SecParseXmlIntoArgs is set to {}", mode.name());
        }
        ms_dbg!(cx, 4, "XML: Initialising parser.");

        // The SAX parser builds no document: a push parser builds it.
        if mode != ParseXmlIntoArgs::OnlyArgs {
            let Some(parser) = PushParser::new(body) else {
                return fail(cx, "XML: Failed to create parsing context.");
            };
            let (outcome, doc) = parser.finish();
            self.doc = doc;
            self.well_formed = outcome.well_formed && !outcome.internal_subset;
            ms_dbg!(cx, 4, "XML: Parsing complete (well_formed {}).", u8::from(self.well_formed));
            if outcome.internal_subset {
                return fail(cx, INTERNAL_SUBSET);
            }
            // Before the document is looked at: a body in an encoding that
            // is not accepted is that error, whether libxml2 could decode
            // it or not.
            if !encoding::is_accepted(body, &outcome) {
                self.drop_document();
                return fail(cx, UNSUPPORTED_ENCODING);
            }
            if !self.well_formed {
                return fail(cx, "XML: Failed to parse document.");
            }
            if !version_is_supported(&outcome) {
                self.drop_document();
                return fail(cx, UNSUPPORTED_VERSION);
            }
        }
        if into_args {
            let Some(parser) = SaxParser::new(body) else {
                return fail(cx, "XML: Failed to create parsing context for ARGS.");
            };
            let mut handler = ArgsHandler::new(cx, body.len());
            let outcome = parser.finish(&mut handler);
            let ArgsHandler { budget, unresolved_entity, .. } = handler;
            if outcome.internal_subset {
                return fail(cx, INTERNAL_SUBSET);
            }
            if !encoding::is_accepted(body, &outcome) {
                return fail(cx, UNSUPPORTED_ENCODING);
            }
            if let Some(over_budget) = budget.error() {
                return fail(cx, &format!("XML: {over_budget}"));
            }
            if !outcome.well_formed {
                return fail(cx, "XML: Failed to parse document for ARGS.");
            }
            // An application that has the entity (from the external subset,
            // which is not loaded here) reads text that no argument has.
            if let Some(name) = unresolved_entity {
                let name = to_hex_if_needed(&name, false);
                return fail(cx, &format!("XML: Unresolved entity reference '{name}' in document for ARGS."));
            }
            if !version_is_supported(&outcome) {
                return fail(cx, UNSUPPORTED_VERSION);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::{FLOOR, PER_BODY_BYTE};
    use modsecurity_types::DebugSink;

    /// Keeps the arguments.
    #[derive(Default)]
    struct Arguments(Vec<(String, String)>);

    impl DebugSink for Arguments {
        fn debug_enabled(&self, _level: u8) -> bool {
            false
        }
        fn debug(&self, _level: u8, _message: &str) {}
    }

    impl Context for Arguments {
        fn add_argument(&mut self, name: &[u8], value: &[u8]) -> bool {
            self.0.push((String::from_utf8_lossy(name).into_owned(), String::from_utf8_lossy(value).into_owned()));
            true
        }
    }

    const MODES: [ParseXmlIntoArgs; 3] = [ParseXmlIntoArgs::Off, ParseXmlIntoArgs::On, ParseXmlIntoArgs::OnlyArgs];
    const INTO_ARGS: [ParseXmlIntoArgs; 2] = [ParseXmlIntoArgs::On, ParseXmlIntoArgs::OnlyArgs];

    /// Parses `body` (given whole): the arguments, the document and the
    /// result.
    fn parse(mode: ParseXmlIntoArgs, body: &[u8]) -> (Vec<(String, String)>, Xml, Result<(), String>) {
        libxml2::init_parser();
        let mut cx = Arguments::default();
        let settings = Settings { external_entities: false, into_args: mode };
        let (xml, result) = Xml::parse(&mut cx, settings, body);
        (cx.0, xml, result)
    }

    /// The arguments as pairs of `&str`, to compare with.
    fn pairs(arguments: &[(String, String)]) -> Vec<(&str, &str)> {
        arguments.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect()
    }

    /// The text of every node `expr` selects in the document of `xml`.
    fn xpath(xml: &Xml, expr: &str) -> Vec<String> {
        let nodes = xml.document().map(|doc| doc.xpath(expr.as_bytes(), &[]).unwrap()).unwrap_or_default();
        nodes.iter().map(|text| String::from_utf8_lossy(text).into_owned()).collect()
    }

    /// `text` in UTF-16, little endian, after its byte order mark.
    fn utf16(text: &str) -> Vec<u8> {
        "\u{feff}".encode_utf16().chain(text.encode_utf16()).flat_map(u16::to_le_bytes).collect()
    }

    /// `values` empty elements `<v/>` inside the elements `path`.
    fn document(path: &[String], values: usize) -> Vec<u8> {
        let open: String = path.iter().map(|name| format!("<{name}>")).collect();
        let close: String = path.iter().rev().map(|name| format!("</{name}>")).collect();
        format!("{open}{}{close}", "<v/>".repeat(values)).into_bytes()
    }

    /// A document type declaration with an internal subset is an error,
    /// whatever the subset declares, in every mode. Nothing after the
    /// declaration is read: the element is in no argument and in no
    /// document.
    #[test]
    fn an_internal_subset_is_refused() {
        let declarations = [
            r#"<!DOCTYPE r [<!ENTITY e "attack">]>"#,
            r#"<!DOCTYPE r [<!ENTITY % p "attack">]>"#,
            r#"<!DOCTYPE r [<!ATTLIST r a CDATA "attack">]>"#,
            r#"<!DOCTYPE r [<!ELEMENT r ANY>]>"#,
            "<!DOCTYPE r [<!-- c --><?pi x?>]>",
            "<!DOCTYPE r []>",
            "<!DOCTYPE r \n\t [ ]>",
            r#"<!DOCTYPE r SYSTEM "r.dtd" [<!ENTITY e "attack">]>"#,
            r#"<!DOCTYPE r PUBLIC "-//X//DTD X//EN" "r.dtd" []>"#,
            r#"<?xml version="1.0" encoding="ISO-8859-1"?><!-- c --><!DOCTYPE r [<!ENTITY e "attack">]>"#,
        ];
        for declaration in declarations {
            let body = format!("{declaration}<r><a>seen</a></r>");
            for body in [body.clone().into_bytes(), utf16(&body)] {
                for mode in MODES {
                    let (arguments, xml, result) = parse(mode, &body);
                    assert_eq!(result.unwrap_err(), INTERNAL_SUBSET, "{declaration} {mode:?}");
                    assert_eq!(arguments, [], "{declaration} {mode:?}");
                    assert!(!xml.well_formed());
                    assert_eq!(xpath(&xml, "//a"), [""; 0], "{declaration} {mode:?}");
                }
            }
        }
    }

    /// A document type declaration without an internal subset is accepted,
    /// with an external identifier too: the external subset is not loaded.
    #[test]
    fn a_doctype_without_internal_subset_is_accepted() {
        let declarations = [
            "<!DOCTYPE r>",
            "<!DOCTYPE r >",
            r#"<!DOCTYPE r SYSTEM "file:///nonexistent/r.dtd">"#,
            r#"<!DOCTYPE r PUBLIC "-//X//DTD X//EN" "http://127.0.0.1:9/r.dtd" >"#,
        ];
        for declaration in declarations {
            // A `[` that does not open an internal subset.
            let body = format!("{declaration}<r><a>[seen]</a></r>");
            for body in [body.clone().into_bytes(), utf16(&body)] {
                for mode in MODES {
                    let (arguments, xml, result) = parse(mode, &body);
                    assert_eq!(result, Ok(()), "{declaration} {mode:?}");
                    if mode != ParseXmlIntoArgs::Off {
                        assert_eq!(pairs(&arguments), [("xml.r.a", "[seen]")]);
                    }
                    if mode != ParseXmlIntoArgs::OnlyArgs {
                        assert!(xml.well_formed());
                        assert_eq!(xpath(&xml, "//a"), ["[seen]"]);
                    }
                }
            }
        }
    }

    /// A reference to an entity that the document type declaration could
    /// declare in its external subset, which is not loaded: libxml2 reads
    /// on without the text of the entity, and the body is an error when
    /// its elements become arguments, which are all there. A document is
    /// built from it without an error, as before.
    #[test]
    fn an_unresolved_entity_is_an_error_of_the_arguments() {
        let unresolved = |name: &str| Err(format!("XML: Unresolved entity reference '{name}' in document for ARGS."));
        let text = [("xml.r.a", "attack"), ("xml.r.b", "seen")];
        let attribute = [("xml.r.a.@v", "12"), ("xml.r.a", "attack"), ("xml.r.b", "seen")];
        let cases = [
            // In the text of an element, and in the value of an attribute.
            (r#"<!DOCTYPE r SYSTEM "r.dtd"><r><a>at&e;tack</a><b>seen</b></r>"#, "e", &text[..]),
            (
                r#"<!DOCTYPE r PUBLIC "-//X//DTD X//EN" "r.dtd"><r><a v="1&nbsp;2">attack</a><b>seen</b></r>"#,
                "nbsp",
                &attribute[..],
            ),
            // The first one is named; one that is not ASCII is escaped.
            (r#"<!DOCTYPE r SYSTEM "r.dtd"><r><a>attack&first;&second;</a><b>seen</b></r>"#, "first", &text[..]),
            ("<!DOCTYPE r SYSTEM \"r.dtd\"><r><a>attack&\u{e9};</a><b>seen</b></r>", "\\xc3\\xa9", &text[..]),
        ];
        for (body, name, expected) in cases {
            for mode in INTO_ARGS {
                let (arguments, _, result) = parse(mode, body.as_bytes());
                assert_eq!(result, unresolved(name), "{body}");
                assert_eq!(pairs(&arguments), expected, "{body}");
            }
            let (_, xml, result) = parse(ParseXmlIntoArgs::Off, body.as_bytes());
            assert_eq!(result, Ok(()), "{body}");
            assert_eq!(xpath(&xml, "//b"), ["seen"]);
        }

        // A document that is not well formed is that error first.
        for mode in INTO_ARGS {
            let (_, _, result) = parse(mode, br#"<!DOCTYPE r SYSTEM "r.dtd"><r><a>&e;</a><b>x</b"#);
            let parser = if mode == ParseXmlIntoArgs::On { "document" } else { "document for ARGS" };
            assert_eq!(result, Err(format!("XML: Failed to parse {parser}.")));
        }
        // Without an external identifier nothing can declare the entity:
        // the document is not well formed, for libxml2 too.
        for mode in MODES {
            let (_, _, result) = parse(mode, b"<r><a>attack&e;</a></r>");
            let parser = if mode == ParseXmlIntoArgs::OnlyArgs { "document for ARGS" } else { "document" };
            assert_eq!(result, Err(format!("XML: Failed to parse {parser}.")));
        }
    }

    /// The five entities of XML and the character references are text.
    #[test]
    fn predefined_entities_and_character_references() {
        let body = br#"<!DOCTYPE r SYSTEM "r.dtd"><r><a>&lt;&gt;&amp;&apos;&quot;&#65;&#x42;</a></r>"#;
        for mode in MODES {
            let (arguments, xml, result) = parse(mode, body);
            assert_eq!(result, Ok(()));
            if mode != ParseXmlIntoArgs::Off {
                assert_eq!(pairs(&arguments), [("xml.r.a", "<>&'\"AB")]);
            }
            if mode != ParseXmlIntoArgs::OnlyArgs {
                assert_eq!(xpath(&xml, "//a"), ["<>&'\"AB"]);
            }
        }
    }

    /// A document declared as XML 1.1, or another 1.x, is read by libxml2
    /// with the rules of 1.0 and is an error. Its document is not kept;
    /// the arguments are there when only they are made.
    #[test]
    fn only_version_1_0_is_accepted() {
        for version in ["1.1", "1.5", "1.10", "1.00"] {
            // U+0085 is a line end in XML 1.1, and a character in 1.0.
            let body = format!("<?xml version=\"{version}\"?><r><a>'\u{85}UNION\u{85}SELECT</a></r>");
            for mode in MODES {
                let (arguments, xml, result) = parse(mode, body.as_bytes());
                assert_eq!(result.unwrap_err(), UNSUPPORTED_VERSION, "{version} {mode:?}");
                assert!(xml.document().is_none() && !xml.well_formed(), "{version} {mode:?}");
                let expected: &[(&str, &str)] =
                    if mode == ParseXmlIntoArgs::OnlyArgs { &[("xml.r.a", "'\u{85}UNION\u{85}SELECT")] } else { &[] };
                assert_eq!(pairs(&arguments), expected, "{version} {mode:?}");
            }
        }
        // 1.0, in a declaration or without one.
        for declaration in [r#"<?xml version="1.0"?>"#, "<?xml version='1.0' standalone='yes'?>", ""] {
            let body = format!("{declaration}<r><a>seen</a></r>");
            for mode in MODES {
                let (_, xml, result) = parse(mode, body.as_bytes());
                assert_eq!(result, Ok(()), "{declaration} {mode:?}");
                assert_eq!(xml.document().is_some(), mode != ParseXmlIntoArgs::OnlyArgs);
            }
        }
        // A version that is not 1.x is not well formed for libxml2, and so
        // is a 1.1 document with another error: that is the error.
        for body in [r#"<?xml version="2.0"?><r/>"#, r#"<?xml version="1.1"?><r><a></r>"#] {
            for mode in MODES {
                let parser = if mode == ParseXmlIntoArgs::OnlyArgs { "document for ARGS" } else { "document" };
                assert_eq!(parse(mode, body.as_bytes()).2, Err(format!("XML: Failed to parse {parser}.")), "{body}");
            }
        }
    }

    /// What libxml2 does with each encoding is what the check is given:
    /// these are bodies it decodes, or tries to.
    #[test]
    fn only_encodings_that_keep_ascii_are_accepted() {
        let refused: [&[u8]; 8] = [
            // In KOI-7 the small Latin letters are Cyrillic capitals, in
            // ISO646-DE `[` is a letter: the rules would not see the text
            // that an application reading the bytes as ASCII gets.
            br#"<?xml version="1.0" encoding="KOI-7"?><r><a>select</a></r>"#,
            br#"<?xml version="1.0" encoding="ISO646-DE"?><r><a>a[0]</a></r>"#,
            br#"<?xml version="1.0" encoding="Shift_JIS"?><r><a>\</a></r>"#,
            br#"<?xml version="1.0" encoding="UTF-7"?><r><a>+ADw-</a></r>"#,
            br#"<?xml version="1.0" encoding="IBM037"?><r><a>x</a></r>"#,
            // UTF-16 and UCS-4 are for a body whose first bytes are in them.
            br#"<?xml version="1.0" encoding="UTF-16"?><r><a>x</a></r>"#,
            br#"<?xml version="1.0" encoding="UCS-4"?><r><a>x</a></r>"#,
            // `<?xml version="1.0" encoding="IBM037"?><r/>` in EBCDIC.
            b"\x4C\x6F\xA7\x94\x93\x40\xA5\x85\x99\xA2\x89\x96\x95\x7E\x7F\xF1\x4B\xF0\x7F\x40\x85\x95\x83\x96\x84\x89\x95\x87\x7E\x7F\xC9\xC2\xD4\xF0\xF3\xF7\x7F\x6F\x6E\x4C\x99\x61\x6E",
        ];
        for body in refused {
            for mode in MODES {
                let (_, xml, result) = parse(mode, body);
                assert_eq!(result, Err(UNSUPPORTED_ENCODING.to_owned()), "{mode:?} {}", body.escape_ascii());
                assert!(xml.document().is_none() && !xml.well_formed(), "{mode:?} {}", body.escape_ascii());
            }
        }
        // A document that libxml2 decoded is not given to the rules, and
        // its elements are not arguments when the document is read first.
        let (arguments, ..) = parse(ParseXmlIntoArgs::On, refused[0]);
        assert_eq!(arguments, []);

        let mut utf16_be = vec![0xFE, 0xFF];
        utf16_be.extend("<r><a>caf\u{e9}</a></r>".encode_utf16().flat_map(u16::to_be_bytes));
        let ucs4: Vec<u8> = "<r><a>caf\u{e9}</a></r>".chars().flat_map(|c| u32::from(c).to_le_bytes()).collect();
        let accepted: [&[u8]; 11] = [
            b"<r><a>caf\xC3\xA9</a></r>",
            b"\xEF\xBB\xBF<r><a>caf\xC3\xA9</a></r>",
            b"<?xml version=\"1.0\" encoding=\"utf8\"?><r><a>caf\xC3\xA9</a></r>",
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r><a>caf\xE9</a></r>",
            b"<?xml version=\"1.0\" encoding=\"latin1\"?><r><a>caf\xE9</a></r>",
            b"<?xml version=\"1.0\" encoding=\"windows-1252\"?><r><a>caf\xE9</a></r>",
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-2\"?><r><a>caf\xE9</a></r>",
            &utf16("<r><a>caf\u{e9}</a></r>"),
            &utf16_be,
            &ucs4,
            // The byte order mark decides, for libxml2 as for every other
            // reader: what the declaration says after it is not used.
            &utf16("<?xml version=\"1.0\" encoding=\"utf-8\"?><r><a>caf\u{e9}</a></r>"),
        ];
        for body in accepted {
            for mode in MODES {
                let (arguments, xml, result) = parse(mode, body);
                assert_eq!(result, Ok(()), "{mode:?} {}", body.escape_ascii());
                if mode != ParseXmlIntoArgs::Off {
                    assert_eq!(pairs(&arguments), [("xml.r.a", "caf\u{e9}")], "{mode:?} {}", body.escape_ascii());
                }
                if mode != ParseXmlIntoArgs::OnlyArgs {
                    assert_eq!(xpath(&xml, "/r/a"), ["caf\u{e9}"], "{mode:?} {}", body.escape_ascii());
                }
            }
        }
        // A name libxml2 has no decoder for is not an encoding to refuse:
        // the body is not parsed.
        let body = br#"<?xml version="1.0" encoding="no-such-encoding"?><r/>"#;
        assert_eq!(parse(ParseXmlIntoArgs::Off, body).2, Err("XML: Failed to parse document.".to_owned()));
    }

    /// The rules see nothing of the text after bytes that libxml2 cannot
    /// decode, so such a body is not a document with less in it.
    #[test]
    fn a_body_that_cannot_be_decoded_is_not_well_formed() {
        // UTF-16 with a high surrogate that no low one follows.
        let mut unpaired = utf16("<r><a>");
        unpaired.extend([0x00, 0xD8]);
        unpaired.extend("attack</a></r>".encode_utf16().flat_map(u16::to_le_bytes));
        // UTF-16 that ends in the middle of a character.
        let mut cut = utf16("<r><a>attack</a></r>");
        cut.push(b'<');
        let bodies: [&[u8]; 5] = [
            b"<r><a>\xFF</a><b>attack</b></r>",
            b"<r><a>\xC3</a><b>attack</b></r>",
            b"<?xml version=\"1.0\" encoding=\"EUC-JP\"?><r><a>\x8F\xFF</a><b>attack</b></r>",
            &unpaired,
            &cut,
        ];
        for body in bodies {
            for mode in MODES {
                let (_, xml, result) = parse(mode, body);
                let parser = if mode == ParseXmlIntoArgs::OnlyArgs { "document for ARGS" } else { "document" };
                assert_eq!(result, Err(format!("XML: Failed to parse {parser}.")), "{mode:?} {}", body.escape_ascii());
                assert!(!xml.well_formed(), "{mode:?} {}", body.escape_ascii());
            }
        }
    }

    /// The arguments of `body`, which is well formed, in document order.
    fn arguments(body: &str) -> Vec<(String, String)> {
        let (on, _, result) = parse(ParseXmlIntoArgs::On, body.as_bytes());
        assert_eq!(result, Ok(()), "{body}");
        let (only_args, _, result) = parse(ParseXmlIntoArgs::OnlyArgs, body.as_bytes());
        assert_eq!(result, Ok(()), "{body}");
        assert_eq!(on, only_args, "{body}");
        on
    }

    /// An element without a child element is an argument, whatever its
    /// text; the white space between the tags of the others is not.
    #[test]
    fn elements_without_children_are_arguments() {
        let body = "<r>\n  <a>1</a>\n  <b> </b>\n  <c/>\n\t<d><e>2</e></d>\r\n</r>";
        assert_eq!(pairs(&arguments(body)), [("xml.r.a", "1"), ("xml.r.b", " "), ("xml.r.c", ""), ("xml.r.d.e", "2")]);
        // A CDATA section is text.
        assert_eq!(pairs(&arguments("<r><a>x<![CDATA[<y>&]]>z</a></r>")), [("xml.r.a", "x<y>&z")]);
    }

    /// Text next to child elements is the value of its element, in one
    /// piece, after the arguments of the children. Before, only an
    /// element without children was an argument.
    #[test]
    fn text_next_to_child_elements_is_an_argument() {
        assert_eq!(
            pairs(&arguments("<user><name>attack<b/></name></user>")),
            [("xml.user.name.b", ""), ("xml.user.name", "attack")]
        );
        assert_eq!(
            pairs(&arguments("<a>at<c>z</c>tack<b/></a>")),
            [("xml.a.c", "z"), ("xml.a.b", ""), ("xml.a", "attack")]
        );
        // At every depth, with the white space around it as written.
        assert_eq!(
            pairs(&arguments("<a> x<b>y<c>1</c> z</b>\n<d/>w</a>")),
            [("xml.a.b.c", "1"), ("xml.a.b", "y z"), ("xml.a.d", ""), ("xml.a", " x\nw")]
        );
    }

    /// Each attribute of a start tag is an argument named after the
    /// element, `.@` and the attribute, with its prefix if it has one. Its
    /// value is the one written: the references to characters and to the
    /// five entities of XML are resolved, once.
    #[test]
    fn attributes_are_arguments() {
        assert_eq!(
            pairs(&arguments(r#"<user name="attack" id='7'><id>7</id></user>"#)),
            [("xml.user.@name", "attack"), ("xml.user.@id", "7"), ("xml.user.id", "7")]
        );
        let body = r#"<r xmlns:p="urn:x"><a p:k="v&amp;w &lt;x&gt;" j="&amp;#38;" e="" q="&#38;&#x26;&quot;&apos;&#65;"/></r>"#;
        assert_eq!(
            pairs(&arguments(body)),
            [
                ("xml.r.@xmlns:p", "urn:x"),
                ("xml.r.a.@p:k", "v&w <x>"),
                ("xml.r.a.@j", "&#38;"),
                ("xml.r.a.@e", ""),
                ("xml.r.a.@q", "&&\"'A"),
                ("xml.r.a", "")
            ]
        );
        // The value in another encoding, and white space as libxml2
        // normalizes it in a value.
        let body = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r a=\"caf\u{e9}\tx\"/>";
        let latin1: Vec<u8> = body.chars().map(|c| c as u8).collect();
        let (arguments, _, result) = parse(ParseXmlIntoArgs::OnlyArgs, &latin1);
        assert_eq!(result, Ok(()));
        assert_eq!(pairs(&arguments), [("xml.r.@a", "caf\u{e9} x"), ("xml.r", "")]);
    }

    /// Each namespace declaration is an argument too (`.@xmlns` or
    /// `.@xmlns:` and the prefix): a parser that does not know namespaces
    /// reads it as an attribute.
    #[test]
    fn namespace_declarations_are_arguments() {
        let body = r#"<r xmlns:p="attack" xmlns="urn:a&amp;b"><p:x/><q xmlns=""/></r>"#;
        assert_eq!(
            pairs(&arguments(body)),
            [
                ("xml.r.@xmlns:p", "attack"),
                ("xml.r.@xmlns", "urn:a&b"),
                ("xml.r.x", ""),
                ("xml.r.q.@xmlns", ""),
                ("xml.r.q", "")
            ]
        );
    }

    /// The transaction refuses an argument at its limit: parsing stops
    /// there, at an attribute or a namespace declaration too, and the body
    /// is an error.
    #[test]
    fn parsing_stops_when_an_argument_is_refused() {
        /// Accepts so many arguments.
        struct Limited(usize, Vec<String>);
        impl DebugSink for Limited {
            fn debug_enabled(&self, _level: u8) -> bool {
                false
            }
            fn debug(&self, _level: u8, _message: &str) {}
        }
        impl Context for Limited {
            fn add_argument(&mut self, name: &[u8], _value: &[u8]) -> bool {
                if self.1.len() == self.0 {
                    return false;
                }
                self.1.push(String::from_utf8_lossy(name).into_owned());
                true
            }
        }
        libxml2::init_parser();
        let settings = Settings { external_entities: false, into_args: ParseXmlIntoArgs::OnlyArgs };
        let cases = [
            (r#"<r a="1" b="2" c="3"><d/></r>"#, 2, vec!["xml.r.@a", "xml.r.@b"]),
            (r#"<r xmlns:a="u" xmlns:b="v" c="3"/>"#, 1, vec!["xml.r.@xmlns:a"]),
            ("<r><a>1</a><b>2</b><c>3</c></r>", 1, vec!["xml.r.a"]),
        ];
        for (body, limit, expected) in cases {
            let mut cx = Limited(limit, Vec::new());
            let (_, result) = Xml::parse(&mut cx, settings, body.as_bytes());
            assert_eq!(result.unwrap_err(), "XML: Failed to parse document for ARGS.", "{body}");
            assert_eq!(cx.1, expected, "{body}");
        }
    }

    /// The error of a body of `body_len` bytes whose arguments exceed
    /// their allowance.
    fn over_budget(body_len: usize) -> String {
        let limit = (PER_BODY_BYTE * body_len).max(FLOOR);
        format!("XML: Argument names and values exceed the limit of {limit} bytes for a {body_len} byte request body")
    }

    /// The size of the names and values of `arguments`.
    fn size(arguments: &[(String, String)]) -> usize {
        arguments.iter().map(|(name, value)| name.len() + value.len()).sum()
    }

    /// Long element names over many values are repeated in the name of
    /// each: the arguments stop at their allowance, with an error. A body
    /// that only gives some of its arguments always reports an error.
    #[test]
    fn total_size_of_arguments_is_bounded() {
        for mode in INTO_ARGS {
            let body = document(&["a".repeat(1_000), "b".repeat(1_000)], 100);
            let (arguments, _, result) = parse(mode, &body);
            assert_eq!(result.unwrap_err(), over_budget(body.len()));
            assert!(size(&arguments) <= FLOOR);
            assert!(arguments.len() < 100);

            // Names of more than 8 times the body, within the floor.
            let path: Vec<String> = ["root", "level", "items", "item", "values", "value"].map(String::from).to_vec();
            let body = document(&path, 1_000);
            let (arguments, _, result) = parse(mode, &body);
            assert_eq!(result, Ok(()));
            assert_eq!(arguments.len(), 1_000);
            assert!(size(&arguments) > PER_BODY_BYTE * body.len() && size(&arguments) <= FLOOR);
        }
    }

    /// The allowance is for names and values together, to the byte, and
    /// the attributes and namespace declarations count as the elements do.
    #[test]
    fn the_allowance_is_exact() {
        // 1000 empty elements in one with a name of 58 bytes are 64 000
        // bytes of names, and `<p>` has the rest of the floor in its name
        // and value, or one byte more.
        let with_pad = |len: usize| {
            let name = "k".repeat(58);
            format!("<{name}>{}<p>{}</p></{name}>", "<v/>".repeat(1000), "v".repeat(len)).into_bytes()
        };
        for mode in INTO_ARGS {
            let (arguments, _, result) = parse(mode, &with_pad(1472));
            assert_eq!((arguments.len(), size(&arguments), result), (1001, FLOOR, Ok(())));
            let body = with_pad(1473);
            let (arguments, _, result) = parse(mode, &body);
            assert_eq!((arguments.len(), size(&arguments)), (1000, 64_000));
            assert_eq!(result.unwrap_err(), over_budget(body.len()));
        }

        // Above the floor: 4 bytes of body for each `<v/>`, 40 of name.
        let path: Vec<String> = ["root", "level", "items", "item", "values", "value"].map(String::from).to_vec();
        let body = document(&path, 20_000);
        let (arguments, _, result) = parse(ParseXmlIntoArgs::OnlyArgs, &body);
        assert_eq!(result.unwrap_err(), over_budget(body.len()));
        let limit = PER_BODY_BYTE * body.len();
        assert!(limit > FLOOR && size(&arguments) <= limit && size(&arguments) + 40 > limit);

        // An attribute and a namespace declaration on each element of a
        // long path.
        let long = "e".repeat(1_000);
        for tag in [r#"<v a="1"/>"#, r#"<v xmlns:p="u"/>"#] {
            let body = format!("<{long}>{}</{long}>", tag.repeat(100)).into_bytes();
            let (arguments, _, result) = parse(ParseXmlIntoArgs::OnlyArgs, &body);
            assert_eq!(result.unwrap_err(), over_budget(body.len()), "{tag}");
            assert!(arguments.len() < 100 && size(&arguments) <= FLOOR, "{tag}");
        }
    }
}
