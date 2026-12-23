//! The SecLang operators: `@rx`, `@pm`, `@contains`, `@detectSQLi`,
//! `@ipMatch`, `@rbl`, `@validateSchema`, `@geoLookup`, ... (`seclang.rs`
//! has the table).
//!
//! An [`Operator`] is built from its [`Param`] by [`instantiate`], which
//! compiles or loads what the parameter names (files and URLs through
//! [`Resources`]) and fails with a message when it cannot: an operator
//! that exists is ready to be asked whether values match. What it may do
//! while matching is the [`Context`] it is given: read its parameter for
//! the transaction at hand, record captures and match positions, write to
//! the debug log. Nothing here knows about rules or transactions; the
//! ModSecurity engine implements [`Context`] and [`Resources`].
//! (`@inspectFile` is part of the engine: it runs Lua with the
//! transaction.)

#![forbid(unsafe_code)]

use std::borrow::Cow;

pub use modsecurity_types::DebugSink;
pub(crate) use modsecurity_types::ms_dbg;

mod begins_with;
mod candidates;
mod compare;
mod contains;
mod contains_word;
pub mod detect_sqli;
pub mod detect_xss;
mod ends_with;
mod fuzzy_hash;
pub mod geo_lookup;
mod ip_match;
mod ip_match_from_file;
mod ip_set;
pub mod libinjection_adapter;
mod needle;
mod no_match;
mod pm;
mod pm_from_file;
mod rbl;
mod rx;
mod seclang;
#[cfg(test)]
mod side_effects;
mod str_eq;
mod str_match;
mod unconditional_match;
#[cfg(test)]
mod upstream_vectors;
mod validate_byte_range;
mod validate_url_encoding;
mod validate_utf8_encoding;
mod validate_xml;
mod verify_cc;
mod verify_cpf;
mod verify_number;
mod verify_ssn;
mod verify_svnr;
mod within;

/// The parameter of an operator (`@op parameter`), as the operator keeps
/// it: the text without its macros, and whether it has any. When it does
/// (`%{TX.x}`), the operator gets the parameter expanded for each
/// transaction from its [`Context`].
#[derive(Debug, Default)]
pub struct Param {
    /// The parameter expanded without a transaction (macros left out):
    /// what operators compile or load when the rules are read.
    pub literal: Vec<u8>,
    has_macros: bool,
    /// Whether the match message shows the parameter expanded for the
    /// transaction or the literal.
    expanded_in_message: bool,
}

impl Param {
    /// A parameter whose text without macros is `literal`.
    pub fn new(literal: Vec<u8>, has_macros: bool) -> Self {
        Param { literal, has_macros, expanded_in_message: false }
    }

    /// A parameter without macros.
    pub fn from_text(text: &str) -> Self {
        Param::new(text.as_bytes().to_vec(), false)
    }

    /// The same parameter, shown in match messages with its macros
    /// expanded.
    pub fn expanded_in_message(self) -> Self {
        Param { expanded_in_message: true, ..self }
    }

    pub fn contains_macro(&self) -> bool {
        self.has_macros
    }

    /// Whether match messages show the parameter with its macros expanded.
    pub fn is_expanded_in_message(&self) -> bool {
        self.expanded_in_message
    }

    /// The literal as text, for operators whose parameter is a file name
    /// or similar.
    pub fn literal_lossy(&self) -> String {
        String::from_utf8_lossy(&self.literal).into_owned()
    }
}

pub use seclang::{Build, EngineOperator, OperatorSpec, SecLangOperator, seclang_operator};

/// What an operator may do while it evaluates a value.
pub trait Context: DebugSink {
    /// `param` with its macros expanded for this transaction, borrowed
    /// when it has none.
    fn param<'p>(&self, param: &'p Param) -> Cow<'p, [u8]>;

    /// Whether the rule has the `capture` action.
    fn captures(&self) -> bool;

    /// Stores a captured value as `TX:<group>` (`TX:0` ... `TX:9`); for
    /// rules that capture ([`Self::captures`]).
    fn set_capture(&mut self, group: usize, value: &[u8]);

    /// Records the position of a match in the input.
    fn offset(&mut self, offset: usize, len: usize);

    /// The database of `SecGeoLookupDb`, for `@geoLookup`; `None` when
    /// there is none.
    fn geo_db(&self) -> Option<std::sync::Arc<geo_lookup::GeoDb>>;

    /// The database of `SecAsnLookupDb`, for `@geoLookup`; `None` when
    /// there is none.
    fn asn_db(&self) -> Option<std::sync::Arc<geo_lookup::GeoDb>>;

    /// Sets `GEO:<name>`, for `@geoLookup`.
    fn set_geo(&mut self, name: &[u8], value: &[u8]);

    /// `SecPcreMatchLimit` (`None` when not set, or 0: PCRE2's own).
    fn pcre_match_limit(&self) -> Option<std::num::NonZeroU32>;

    /// Reports a regular expression that failed to compile.
    fn regex_compile_error(&mut self, pattern: &str);

    /// Reports a failed regular expression search by `op_name` (`error`:
    /// the match limit it hit, or what else went wrong).
    fn regex_search_error(&mut self, pattern: &str, error: modsecurity_native::regex::MatchError, op_name: &str);

    /// `SecHttpBlKey` (empty when not set), for `@rbl`.
    fn httpbl_key(&self) -> &[u8];

    /// The document the XML request body processor parsed and whether it
    /// is well formed, for `@validateDTD` and
    /// `@validateSchema`; `None` without a document.
    fn xml_document(&self) -> Option<(&modsecurity_native::libxml2::Document, bool)>;
}

/// Where a resource named in a configuration was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLookup {
    /// The path to open, when the resource was found.
    pub path: Option<String>,
    /// `Looking at: '…', '…'`: the places tried, for error messages.
    pub looked_at: String,
}

/// How operators get the files and URLs their parameters name
/// (`@pmFromFile`, `@ipMatchFromFile`, `@fuzzyHash`, `@validateDTD`,
/// `@validateSchema`).
pub trait Resources {
    /// Looks for `resource` as given and relative to the configuration
    /// file `config`.
    fn find(&self, resource: &str, config: &str) -> ResourceLookup;

    /// Downloads `url` (`https://...`); the error is the message to
    /// report.
    fn download(&self, url: &str) -> Result<Vec<u8>, String>;
}

/// A SecRule operator (`@rx`, `@pm`, ...).
pub trait Operator: Send + Sync + std::fmt::Debug {
    /// The operator name shown in match messages and the debug log (e.g.
    /// `Rx`).
    fn name(&self) -> &'static str;

    /// The parameter, for operators that take one.
    fn param(&self) -> Option<&Param> {
        None
    }

    /// Whether `input` matches (before the negation of `!@op`).
    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool;

    /// The result of the rule's operator: [`Operator::evaluate`] with the
    /// negation of `!@op` applied. Operators whose failures must not match
    /// even when negated override this.
    fn evaluate_negatable(&self, negated: bool, cx: &mut dyn Context, input: &[u8]) -> bool {
        self.evaluate(cx, input) != negated
    }

    /// Whether the operator is known not to match a plain value: one of
    /// ASCII letters and digits only (the empty value is one). A rule
    /// whose operator says so need not be given such a value.
    fn never_matches_plain(&self) -> bool {
        false
    }

    /// The result for `input` of an operator that needs nothing else to
    /// give it: a parameter without macros, and nothing to ask of its
    /// [`Context`] or to report to it. A rule that tests one variable with
    /// such an operator is decided without being evaluated. `None` for
    /// any other operator.
    fn evaluate_alone(&self, _input: &[u8]) -> Option<bool> {
        None
    }

    /// The text logged for a match of `value` in the variable `key`;
    /// `param` is the parameter as the message shows it.
    fn resolve_match_message(&self, param: &[u8], key: &[u8], value: &[u8]) -> Vec<u8> {
        let from_request = self.param().is_some_and(Param::is_expanded_in_message);
        match_message(self.name(), MessageParam { shown: param, from_request }, key, value)
    }
}

/// The parameter of an operator in its match message.
#[derive(Debug, Clone, Copy)]
pub struct MessageParam<'a> {
    /// The parameter as the message shows it.
    pub shown: &'a [u8],
    /// Whether it is the parameter with its macros expanded, and so can
    /// hold values of the request.
    pub from_request: bool,
}

/// The usual match message of an operator called `name`. What comes from
/// the request (the variable, its value, a parameter with its macros
/// expanded) has its quotes escaped ([`escape_quotes`]), after it is cut
/// to its length, so that an escape is never cut; a parameter the rule
/// wrote is as written.
///
/// [`escape_quotes`]: modsecurity_codec::chars::escape_quotes
pub fn match_message(name: &str, param: MessageParam<'_>, key: &[u8], value: &[u8]) -> Vec<u8> {
    use modsecurity_codec::chars::{escape_quotes, limit_to, to_hex_if_needed, to_hex_limited};
    let shown = limit_to(200, param.shown);
    let mut ret = Vec::new();
    ret.extend_from_slice(b"Matched \"Operator `");
    ret.extend_from_slice(name.as_bytes());
    ret.extend_from_slice(b"' with parameter `");
    ret.extend_from_slice(if param.from_request { escape_quotes(&shown) } else { Cow::Borrowed(&shown[..]) }.as_ref());
    ret.extend_from_slice(b"' against variable `");
    ret.extend_from_slice(&escape_quotes(to_hex_if_needed(key, false).as_bytes()));
    ret.extend_from_slice(b"' (Value: `");
    ret.extend_from_slice(&escape_quotes(to_hex_limited(100, value, false).as_bytes()));
    ret.extend_from_slice(b"' )");
    ret
}

/// Builds the operator named `name` (case insensitive, without the `@`)
/// with the parameter `param`, compiling or loading what the parameter
/// names; `file` is the configuration file of the rule. `None` when it is
/// not one of this crate's, `Some(Err(message))` when it cannot be built.
/// Besides the SecLang operators ([`seclang::seclang_operator`]) it
/// builds `noMatch`, which the unit suite of the original ModSecurity
/// tests.
pub fn instantiate(
    name: &str,
    param: Param,
    file: &str,
    resources: &dyn Resources,
) -> Option<Result<Box<dyn Operator>, String>> {
    let name = name.to_ascii_lowercase();
    if name == "nomatch" {
        return Some(Ok(Box::new(no_match::NoMatch)));
    }
    match seclang::find(&name)?.build {
        Build::Operator(build) => Some(build(param, file, resources)),
        Build::Engine(_) => None,
    }
}

/// Evaluating operators in tests, against a context that records nothing.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// A context for a rule that captures, without macros or debug log.
    #[derive(Default)]
    pub struct TestContext {
        pub captures: Vec<(usize, Vec<u8>)>,
        pub offsets: Vec<(usize, usize)>,
        pub httpbl_key: Vec<u8>,
        pub geo_db: Option<std::sync::Arc<geo_lookup::GeoDb>>,
        pub asn_db: Option<std::sync::Arc<geo_lookup::GeoDb>>,
        /// The `GEO` entries set.
        pub geo: Vec<(Vec<u8>, Vec<u8>)>,
    }

    impl DebugSink for TestContext {
        fn debug_enabled(&self, _level: u8) -> bool {
            false
        }
        fn debug(&self, _level: u8, _message: &str) {}
    }

    impl Context for TestContext {
        fn param<'p>(&self, param: &'p Param) -> Cow<'p, [u8]> {
            Cow::Borrowed(&param.literal)
        }
        fn captures(&self) -> bool {
            true
        }
        fn set_capture(&mut self, group: usize, value: &[u8]) {
            self.captures.push((group, value.to_vec()));
        }
        fn offset(&mut self, offset: usize, len: usize) {
            self.offsets.push((offset, len));
        }
        fn geo_db(&self) -> Option<std::sync::Arc<geo_lookup::GeoDb>> {
            self.geo_db.clone()
        }
        fn asn_db(&self) -> Option<std::sync::Arc<geo_lookup::GeoDb>> {
            self.asn_db.clone()
        }
        fn set_geo(&mut self, name: &[u8], value: &[u8]) {
            self.geo.push((name.to_vec(), value.to_vec()));
        }
        fn pcre_match_limit(&self) -> Option<std::num::NonZeroU32> {
            None
        }
        fn regex_compile_error(&mut self, _pattern: &str) {}
        fn regex_search_error(
            &mut self,
            _pattern: &str,
            _error: modsecurity_native::regex::MatchError,
            _op_name: &str,
        ) {
        }
        fn httpbl_key(&self) -> &[u8] {
            &self.httpbl_key
        }
        fn xml_document(&self) -> Option<(&modsecurity_native::libxml2::Document, bool)> {
            None
        }
    }

    /// Resources of the local file system: names as given, then relative to
    /// the directory of the configuration file. No downloads.
    pub struct LocalFiles;

    impl Resources for LocalFiles {
        fn find(&self, resource: &str, config: &str) -> ResourceLookup {
            let dir = config.rfind('/').map_or("", |i| &config[..i]);
            let relative = format!("{dir}/{resource}");
            for candidate in [resource, relative.as_str()] {
                if std::fs::File::open(candidate).is_ok() {
                    return ResourceLookup { path: Some(candidate.to_string()), looked_at: String::new() };
                }
            }
            ResourceLookup { path: None, looked_at: format!("Looking at: '{resource}', '{relative}'.") }
        }
        fn download(&self, url: &str) -> Result<Vec<u8>, String> {
            Err(format!("no downloads in tests: {url}"))
        }
    }

    /// `op` applied to `input`.
    pub fn eval(op: &dyn Operator, input: &[u8]) -> bool {
        op.evaluate(&mut TestContext::default(), input)
    }
}
