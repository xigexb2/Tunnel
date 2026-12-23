//! The operators by their SecLang names (`@rx`, `@pmFromFile`, ...): one
//! table that the configuration parser consults and [`instantiate`]
//! builds from.
//!
//! `@pmf` is another name of `@pmFromFile`, and `@ipMatchF` of
//! `@ipMatchFromFile`. `@validateHash`, `@gsbLookup` and `@rsub` are
//! recognised but not supported. `@inspectFile` and `@verifyChallenge` are
//! listed here but built by the engine (they need the transaction: the
//! first runs Lua with it, the second checks a challenge token against its
//! client).

use crate::{Operator, Param, Resources};

/// What SecLang knows of an operator name.
#[derive(Debug, Clone, Copy)]
pub enum SecLangOperator {
    /// One the engine can build.
    Supported(&'static OperatorSpec),
    /// One SecLang recognises but this library does not support: its name
    /// in the "not yet supported" error.
    NotSupported(&'static str),
}

/// Builds an operator from its parameter, the configuration file of its
/// rule and the resources.
pub type BuildOperator = fn(Param, &str, &dyn Resources) -> Result<Box<dyn Operator>, String>;

/// How an operator is built.
#[derive(Clone, Copy)]
pub enum Build {
    Operator(BuildOperator),
    /// The engine builds it: it needs the transaction.
    Engine(EngineOperator),
}

/// The operators the engine builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineOperator {
    InspectFile,
    VerifyChallenge,
}

/// An operator of SecLang.
pub struct OperatorSpec {
    /// Its name in error messages (`rx`, `pmFromFile`, ...).
    pub name: &'static str,
    /// The other names it is written as, in lower case (`pmf`).
    aliases: &'static [&'static str],
    /// Whether it takes a parameter.
    pub takes_param: bool,
    /// Whether its parameter is a regular expression: it is kept as
    /// written, since PCRE reads `\"` as `"` itself.
    pub regex_param: bool,
    /// Why this build cannot run it, when it cannot (`@geoLookup` without
    /// MaxMind).
    pub unavailable: Option<&'static str>,
    pub build: Build,
}

impl std::fmt::Debug for OperatorSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorSpec").field("name", &self.name).finish_non_exhaustive()
    }
}

impl OperatorSpec {
    /// `@rx`, which a bare parameter is (`SecRule ARGS "foo"`).
    pub fn rx() -> &'static OperatorSpec {
        find("rx").expect("@rx is in the table")
    }

    /// Whether `name` (lower case) is one of its names.
    fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name) || self.aliases.contains(&name)
    }
}

/// The operator `@name` (`name` without the `@`, case insensitive), or
/// `None` when SecLang has no such operator.
pub fn seclang_operator(name: &str) -> Option<SecLangOperator> {
    let name = name.to_ascii_lowercase();
    if let Some(&(_, shown)) = NOT_SUPPORTED.iter().find(|(n, _)| *n == name) {
        return Some(SecLangOperator::NotSupported(shown));
    }
    find(&name).map(SecLangOperator::Supported)
}

/// The operator one of whose names is `name` (lower case).
pub(crate) fn find(name: &str) -> Option<&'static OperatorSpec> {
    OPERATORS.iter().find(|op| op.is(name))
}

/// The operators SecLang recognises but this library does not support:
/// (name in lower case, name in the error).
const NOT_SUPPORTED: &[(&str, &str)] =
    &[("gsblookup", "GsbLookup"), ("rsub", "Rsub"), ("validatehash", "ValidateHash")];

/// An operator without a parameter.
const fn plain(name: &'static str, build: BuildOperator) -> OperatorSpec {
    OperatorSpec {
        name,
        aliases: &[],
        takes_param: false,
        regex_param: false,
        unavailable: None,
        build: Build::Operator(build),
    }
}

/// An operator with a parameter.
const fn with_param(name: &'static str, build: BuildOperator) -> OperatorSpec {
    OperatorSpec {
        name,
        aliases: &[],
        takes_param: true,
        regex_param: false,
        unavailable: None,
        build: Build::Operator(build),
    }
}

/// An operator the engine builds.
const fn engine(name: &'static str, takes_param: bool, operator: EngineOperator) -> OperatorSpec {
    OperatorSpec {
        name,
        aliases: &[],
        takes_param,
        regex_param: false,
        unavailable: None,
        build: Build::Engine(operator),
    }
}

/// An operator that cannot fail to be built.
fn ready(op: impl Operator + 'static) -> Result<Box<dyn Operator>, String> {
    Ok(Box::new(op))
}

/// An operator that compiles or loads something to be built.
fn built(op: Result<impl Operator + 'static, String>) -> Result<Box<dyn Operator>, String> {
    op.map(|op| Box::new(op) as Box<dyn Operator>)
}

use crate::*;

pub(crate) static OPERATORS: &[OperatorSpec] = &[
    with_param("beginsWith", |p, _, _| ready(begins_with::BeginsWith::new(p))),
    with_param("contains", |p, _, _| ready(contains::Contains::new(p))),
    with_param("containsWord", |p, _, _| ready(contains_word::ContainsWord::new(p))),
    plain("detectSQLi", |_, _, _| ready(detect_sqli::DetectSQLi::new())),
    plain("detectXSS", |_, _, _| ready(detect_xss::DetectXSS::new())),
    with_param("endsWith", |p, _, _| ready(ends_with::EndsWith::new(p))),
    with_param("eq", |p, _, _| ready(compare::Compare::new(compare::Comparison::Eq, p))),
    with_param("fuzzyHash", |p, file, r| built(fuzzy_hash::FuzzyHash::new(p, file, r))),
    with_param("ge", |p, _, _| ready(compare::Compare::new(compare::Comparison::Ge, p))),
    OperatorSpec { unavailable: geo_lookup::UNAVAILABLE, ..plain("geoLookup", |_, _, _| ready(geo_lookup::GeoLookup)) },
    with_param("gt", |p, _, _| ready(compare::Compare::new(compare::Comparison::Gt, p))),
    engine("inspectFile", true, EngineOperator::InspectFile),
    with_param("ipMatch", |p, _, _| built(ip_match::IpMatch::new(p))),
    OperatorSpec {
        aliases: &["ipmatchfromfile"],
        ..with_param("ipMatchF", |p, file, r| built(ip_match::IpMatch::from_file(p, file, r)))
    },
    with_param("le", |p, _, _| ready(compare::Compare::new(compare::Comparison::Le, p))),
    with_param("lt", |p, _, _| ready(compare::Compare::new(compare::Comparison::Lt, p))),
    with_param("pm", |p, _, _| ready(pm::Pm::new(p))),
    OperatorSpec { aliases: &["pmf"], ..with_param("pmFromFile", |p, file, r| built(pm::Pm::from_files(p, file, r))) },
    with_param("rbl", |p, _, _| ready(rbl::Rbl::new(p))),
    OperatorSpec { regex_param: true, ..with_param("rx", |p, _, _| built(rx::Rx::new(p))) },
    OperatorSpec { regex_param: true, ..with_param("rxGlobal", |p, _, _| built(rx::Rx::global(p))) },
    with_param("streq", |p, _, _| ready(str_eq::StrEq::new(p))),
    with_param("strmatch", |p, _, _| ready(str_match::StrMatch::new(p))),
    plain("unconditionalMatch", |_, _, _| ready(unconditional_match::UnconditionalMatch)),
    with_param("validateByteRange", |p, _, _| built(validate_byte_range::ValidateByteRange::new(p))),
    with_param("validateDTD", |p, file, r| built(validate_xml::ValidateDTD::new(p, file, r))),
    with_param("validateSchema", |p, file, r| built(validate_xml::ValidateSchema::new(p, file, r))),
    plain("validateUrlEncoding", |_, _, _| ready(validate_url_encoding::ValidateUrlEncoding)),
    plain("validateUtf8Encoding", |_, _, _| ready(validate_utf8_encoding::ValidateUtf8Encoding)),
    engine("verifyChallenge", false, EngineOperator::VerifyChallenge),
    with_param("verifyCC", |p, _, _| built(verify_cc::VerifyCC::new(p))),
    with_param("verifyCPF", |p, _, _| built(verify_number::VerifyNumber::new(verify_number::Kind::Cpf, p))),
    with_param("verifySSN", |p, _, _| built(verify_number::VerifyNumber::new(verify_number::Kind::Ssn, p))),
    with_param("verifySVNR", |p, _, _| built(verify_number::VerifyNumber::new(verify_number::Kind::Svnr, p))),
    with_param("within", |p, _, _| ready(within::Within::new(p))),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn supported(name: &str) -> &'static OperatorSpec {
        match seclang_operator(name) {
            Some(SecLangOperator::Supported(op)) => op,
            other => panic!("{name}: {other:?}"),
        }
    }

    #[test]
    fn names_are_case_insensitive_and_have_aliases() {
        for op in OPERATORS {
            assert!(std::ptr::eq(supported(op.name), op));
            assert!(std::ptr::eq(supported(&op.name.to_ascii_uppercase()), op));
        }
        assert_eq!(supported("pmf").name, "pmFromFile");
        assert_eq!(supported("PMF").name, "pmFromFile");
        assert_eq!(supported("ipMatchFromFile").name, "ipMatchF");
        assert!(supported("rx").regex_param && supported("rxGlobal").regex_param && !supported("pm").regex_param);
        assert!(!supported("detectSQLi").takes_param && supported("pm").takes_param);
        assert!(matches!(seclang_operator("validateHash"), Some(SecLangOperator::NotSupported("ValidateHash"))));
        assert!(matches!(seclang_operator("RSUB"), Some(SecLangOperator::NotSupported("Rsub"))));
        assert!(seclang_operator("noMatch").is_none());
        assert!(seclang_operator("nosuch").is_none());
    }
}
