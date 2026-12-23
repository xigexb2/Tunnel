//! The libinjection SQLi and XSS detectors, as `@detectSQLi` and
//! `@detectXSS` run them.
//!
//! libinjection is the pure Rust `libinjection` crate
//! (`crates/libinjection`). Its SQLi detector follows libinjection's
//! fingerprinting; its XSS detector is a different (blocklist based)
//! design, so `@detectXSS` verdicts differ from the C library on some
//! inputs (`MIGRATION.md` lists them). The Rust detectors never report a
//! parser error; [`Detection::ParserError`] is for a detector that can
//! (an operator is built with its detector: `DetectSQLi::with_detector`).

pub use ::libinjection::{sqli::Fingerprint, xss};

/// What a detector says about an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detection<F> {
    /// No injection.
    Clean,
    /// An injection, with what the detector found: for SQLi the
    /// libinjection fingerprint (e.g. `s&1o`), for XSS what would run and
    /// where.
    Attack(F),
    /// The detector's parser failed (`LIBINJECTION_RESULT_ERROR` in
    /// libinjection v4), handled in fail-safe mode as an attack.
    ParserError,
}

impl<F> Detection<F> {
    /// Whether the operator matches: on an attack and, to fail safe, on a
    /// parser error.
    pub fn is_malicious(&self) -> bool {
        !matches!(self, Detection::Clean)
    }

    /// The name of the result in the debug log.
    pub fn as_str(&self) -> &'static str {
        match self {
            Detection::Attack(_) => "attack-detected",
            Detection::Clean => "no-attack",
            Detection::ParserError => "parser-error",
        }
    }
}

/// Checks `input` for SQL injection.
pub fn detect_sqli(input: &[u8]) -> Detection<Fingerprint> {
    match ::libinjection::detect_sqli(input) {
        Some(finding) => Detection::Attack(finding.fingerprint),
        None => Detection::Clean,
    }
}

/// Checks `input` for cross-site scripting.
pub fn detect_xss(input: &[u8]) -> Detection<xss::Finding<'_>> {
    match ::libinjection::detect_xss(input) {
        Some(finding) => Detection::Attack(finding),
        None => Detection::Clean,
    }
}

/// The input as shown in the libinjection debug messages: hex escaped and
/// limited to 80 characters. Only built when such a message is logged.
pub(crate) fn loggable_input(input: &[u8]) -> String {
    modsecurity_codec::chars::to_hex_limited(80, input, false)
}

/// An SQLi detector: what `@detectSQLi` asks.
pub type SqliDetector = fn(&[u8]) -> Detection<Fingerprint>;
/// An XSS detector: what `@detectXSS` asks.
pub type XssDetector = for<'a> fn(&'a [u8]) -> Detection<xss::Finding<'a>>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::eval;
    use crate::{detect_sqli::DetectSQLi, detect_xss::DetectXSS};

    #[test]
    fn detectors() {
        assert!(
            matches!(detect_sqli(b"1' OR '1'='1"), Detection::Attack(fingerprint) if fingerprint.as_bytes() == b"s&sos")
        );
        assert_eq!(detect_sqli(b"hello"), Detection::Clean);
        assert!(
            matches!(detect_xss(b"<script>alert(1)</script>"), Detection::Attack(found) if found.to_string() == "<script> tag in text context")
        );

        // A detector whose parser fails: the operators match, to fail safe.
        assert!(eval(&DetectSQLi::with_detector(|_| Detection::ParserError), b"hello"));
        assert!(eval(&DetectXSS::with_detector(|_| Detection::ParserError), b"hello"));
        assert!(!eval(&DetectSQLi::new(), b"hello"));
        assert!(!eval(&DetectXSS::new(), b"hello"));
    }

    /// The operators say that a plain value cannot match, so that the
    /// engine does not give them one; a detector put in their place says
    /// nothing (the failing one matches `hello`).
    #[test]
    fn a_plain_value_is_not_given_to_libinjection() {
        use crate::Operator;
        assert!(DetectSQLi::new().never_matches_plain());
        assert!(DetectXSS::new().never_matches_plain());
        assert!(!DetectSQLi::with_detector(|_| Detection::ParserError).never_matches_plain());
        assert!(!DetectXSS::with_detector(|_| Detection::ParserError).never_matches_plain());
        for plain in [&b""[..], b"1union", b"select", b"onerror", b"0x1f", b"Zz09"] {
            assert!(!eval(&DetectSQLi::new(), plain));
            assert!(!eval(&DetectXSS::new(), plain));
        }
    }
}
