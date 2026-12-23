//! What each operator leaves behind besides its answer, as it is today:
//! the match positions it records (`Context::offset`, which the engine
//! uses for `sanitizeMatchedBytes` and the reference of the rule message)
//! and the values it captures (`TX:0` ... for a rule with `capture`).
//!
//! The operators do not agree on this (`@contains` records the match,
//! `@strmatch` does not; `@within` records a position in its parameter);
//! a change to what one records changes its row here, on purpose. The
//! operators that are not here need what this test does not have: a
//! database (`@geoLookup`), the network (`@rbl`), the `ssdeep` feature
//! (`@fuzzyHash`), a parsed XML document (`@validateDTD`,
//! `@validateSchema`).

use crate::test_support::{LocalFiles, TestContext};
use crate::{Param, instantiate};

/// What evaluating an operator gave: `match` or `no`, then each offset as
/// `@offset+length`, then each capture as `group=value`.
fn effects(name: &str, param: &str, input: &[u8]) -> String {
    // A configuration file in `test/`, which the files named are relative to.
    let config = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/vectors.json");
    let op = match instantiate(name, Param::from_text(param), config, &LocalFiles) {
        Some(Ok(op)) => op,
        other => panic!("@{name} {param:?}: {:?}", other.map(|r| r.map(|_| ()))),
    };
    let mut cx = TestContext::default();
    let matched = op.evaluate_negatable(false, &mut cx, input);
    let mut out = vec![if matched { "match".to_string() } else { "no".to_string() }];
    out.extend(cx.offsets.iter().map(|(offset, len)| format!("@{offset}+{len}")));
    out.extend(cx.captures.iter().map(|(group, value)| format!("{group}={}", value.escape_ascii())));
    out.join(" ")
}

#[test]
fn what_operators_record() {
    #[rustfmt::skip]
    let table: &[(&str, &str, &[u8], &str)] = &[
        // The string operators.
        ("beginsWith", "abc", b"abcdef", "match @0+3"),
        ("endsWith", "def", b"abcdef", "match @3+3"),
        ("contains", "def", b"abcdefghi", "match @3+3"),
        // The search of `@contains`, without its offset.
        ("strmatch", "def", b"abcdefghi", "match"),
        ("streq", "abc", b"abc", "match"),
        // A position in the parameter, not in the value.
        ("within", "GET,POST,HEAD", b"POST", "match @4+4"),
        ("containsWord", "foo", b"a foo b", "match @2+3"),
        // Nothing when the value is the parameter.
        ("containsWord", "foo", b"foo", "match"),
        // The comparisons.
        ("eq", "5", b"5", "match"),
        ("gt", "5", b"7", "match"),
        // Regular expressions.
        ("rx", "(a)(b)", b"xaby", "match @1+2 @1+1 @2+1 0=ab 1=a 2=b"),
        ("rx", "b", b"abcb", "match @1+1 0=b"),
        // An empty expression records no offset.
        ("rx", "", b"abc", "match"),
        ("rxGlobal", "(a)", b"aa", "match @0+1 @0+1 @1+1 @1+1 0=a 1=a 2=a 3=a"),
        ("rxGlobal", "[a-z]*", b"aaa0bbb", "match @0+3 @3+0 @4+3 @7+0 0=aaa 1= 2=bbb 3="),
        // Phrases.
        ("pm", "foo bar", b"xxbarxx", "match @2+3 0=bar"),
        ("pmFromFile", "test-cases/secrules-language-tests/operators/op/pmFromFile-01.dat", b"xxxdefyyy", "match @3+3 0=def"),
        // Numbers.
        ("verifyCC", "\\d{13,16}", b"cc 4111111111111111 x", "match @3+16 0=4111111111111111"),
        ("verifySSN", "\\d{3}-\\d{2}-\\d{4}", b"ssn 078-05-1120 x", "match @4+11 0=078-05-1120"),
        ("verifyCPF", "\\d{3}\\.\\d{3}\\.\\d{3}-\\d{2}", b"cpf 111.444.777-35", "match @4+14 0=111.444.777-35"),
        ("verifySVNR", "\\d{10}", b"svnr 1237010180", "match @5+10 0=1237010180"),
        // Detectors.
        ("detectSQLi", "", b"1' or '1'='1", "match 0=s&sos"),
        ("detectXSS", "", b"<script>alert(1)</script>", "match 0=<script>alert(1)</script>"),
        // Addresses.
        ("ipMatch", "10.0.0.0/8", b"10.0.0.1", "match"),
        // An IPv4-mapped address is not the IPv4 address.
        ("ipMatch", "10.0.0.0/8", b"::ffff:10.0.0.1", "no"),
        ("ipMatchF", "modsecurity-regression-ip-list.txt", b"8.8.4.4", "match"),
        // Validators.
        ("validateByteRange", "32-126", b"a\x01b\x02", "match @1+1 @3+1"),
        // Runs 3 bytes past the end of the value.
        ("validateUrlEncoding", "", b"abc%zz", "match @3+6"),
        // Runs 2 bytes past the end of the value.
        ("validateUtf8Encoding", "", b"ab\xff", "match @2+3"),
        // A truncated character records nothing.
        ("validateUtf8Encoding", "", b"ab\xc3", "match"),
        // Without a parameter.
        ("unconditionalMatch", "", b"x", "match"),
        ("noMatch", "", b"x", "no"),
    ];
    let mut differ = Vec::new();
    for &(name, param, input, expected) in table {
        let got = effects(name, param, input);
        if got != expected {
            differ.push(format!("(\"{name}\", {param:?}, b\"{}\", \"{got}\"),", input.escape_ascii()));
        }
    }
    assert!(differ.is_empty(), "rows that differ, as they are now:\n{}", differ.join("\n"));
}
