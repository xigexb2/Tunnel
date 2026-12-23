//! A value through the two detectors of libinjection, without a rule: the
//! input is the value.
//!
//! Besides not panicking and ending in the time its length takes:
//!
//! - a finding can be written (it goes to the debug log), and an SQLi
//!   fingerprint has one to five symbols;
//! - a value of ASCII letters and digits only is neither SQLi nor XSS,
//!   which the engine relies on to not give such a value to the two
//!   operators (`Operator::never_matches_plain`).

pub fn run(value: &[u8]) {
    let sqli = libinjection::detect_sqli(value);
    let xss = libinjection::detect_xss(value);
    if let Some(found) = &sqli {
        let symbols = found.fingerprint.as_bytes().len();
        assert!((1..=5).contains(&symbols), "a fingerprint of {symbols} symbols");
        assert!(!found.to_string().is_empty());
    }
    if let Some(found) = &xss {
        assert!(!found.to_string().is_empty());
    }
    if value.iter().all(u8::is_ascii_alphanumeric) {
        assert!(sqli.is_none(), "a value of letters and digits is SQLi: {sqli:?}");
        assert!(xss.is_none(), "a value of letters and digits is XSS: {xss:?}");
    }
}
