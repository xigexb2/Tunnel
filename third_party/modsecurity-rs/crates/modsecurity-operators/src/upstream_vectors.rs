//! The operator vectors of the original project
//! (`test/test-cases/secrules-language-tests/operators/*.json`), run on
//! this crate alone.
//!
//! The engine's `unit_tests` runner runs them too, through a rule; this
//! runs them without the engine, so that a change in the crate is checked
//! by the crate's own tests. It also checks the groups an `@rx` captures
//! (`re_groups`), which the engine's runner does not look at.

use std::collections::BTreeSet;

use crate::seclang::OPERATORS;
use crate::test_support::{LocalFiles, TestContext};
use crate::{Param, instantiate};

#[path = "../../../test/vectors/read.rs"]
mod vectors;

/// Operators that no vector checks here: none upstream, or only ones that
/// are skipped (`@geoLookup`). Their own modules test them, or the engine's
/// suites (`@validateDTD`, `@validateSchema`; the last two are built by the
/// engine).
const WITHOUT_VECTORS: &[&str] =
    &["fuzzyHash", "geoLookup", "ipMatchF", "rbl", "validateDTD", "validateSchema", "inspectFile", "verifyChallenge"];

/// The vectors that need a resource this test does not have: the
/// `@geoLookup` ones need a GeoIP database (the engine's runner has one).
const SKIPPED_RESOURCE: &str = "geoip";

/// The vectors whose `re_groups` leave out the empty matches of an
/// `@rxGlobal`, and what it captures: an empty match is captured as an
/// empty value.
const EMPTY_MATCHES: &[(&str, usize, &[&str])] =
    &[("rxGlobal.json", 17, &["aaa", "", "bbb", ""]), ("rxGlobal.json", 18, &["aaa", "", "", "bbb", ""])];

#[test]
fn upstream_vectors() {
    // The vectors name their files relative to `test/`.
    let config = vectors::test_dir().join("vectors.json").to_string_lossy().into_owned();
    let mut covered = BTreeSet::new();
    let mut failures = Vec::new();
    let (mut count, mut skipped) = (0, 0);
    for (file, i, vector) in vectors::read("operators") {
        assert_eq!(vectors::text(&vector, "type"), b"op", "{file} #{i}");
        if vectors::text(&vector, "resource") == SKIPPED_RESOURCE.as_bytes() {
            skipped += 1;
            continue;
        }
        let name = String::from_utf8(vectors::text(&vector, "name")).unwrap();
        let param = String::from_utf8(vectors::text(&vector, "param")).unwrap();
        let input = vectors::bytes(&vector, "input");
        let expected = vector["ret"].as_i64().unwrap() != 0;
        count += 1;
        if let Some(spec) = OPERATORS.iter().find(|op| op.name.eq_ignore_ascii_case(&name)) {
            covered.insert(spec.name);
        }

        let mut cx = TestContext::default();
        let matched = match instantiate(&name, Param::from_text(&param), &config, &LocalFiles) {
            Some(Ok(op)) => op.evaluate_negatable(false, &mut cx, &input),
            // An operator whose parameter is not valid is not built and
            // matches nothing; except `@validateByteRange`: no byte is in
            // a range that is not valid, so any byte of the input matches
            // (as the engine's runner has it).
            Some(Err(_)) => name.eq_ignore_ascii_case("validateByteRange") && !input.is_empty(),
            None => panic!("{file} #{i}: no operator {name}"),
        };
        let mut problems = Vec::new();
        if matched != expected {
            problems.push(format!("matched: {matched}"));
        }
        // The groups an `@rx` captures; the first ones for an `@rxGlobal`.
        let groups = match EMPTY_MATCHES.iter().find(|(f, n, _)| *f == file && *n == i) {
            Some((_, _, captured)) => Some(captured.iter().map(|c| c.as_bytes()).collect()),
            None => vector
                .get("re_groups")
                .and_then(|g| g.as_array())
                .map(|g| g.iter().map(|g| g.as_str().unwrap().as_bytes()).collect::<Vec<_>>()),
        };
        if let Some(groups) = groups {
            let global = name.eq_ignore_ascii_case("rxGlobal");
            let captured: Vec<&[u8]> = cx.captures.iter().map(|(_, value)| value.as_slice()).collect();
            let first = captured.get(..groups.len()).unwrap_or(&captured);
            if first != groups.as_slice() || (!global && captured.len() != groups.len()) {
                let shown: Vec<_> = captured.iter().map(|c| c.escape_ascii().to_string()).collect();
                problems.push(format!("captured {shown:?}"));
            }
        }
        if !problems.is_empty() {
            failures.push(format!(
                "{file} #{i}: @{name} {param:?} on \"{}\": {}",
                input.escape_ascii(),
                problems.join(", ")
            ));
        }
    }
    assert!(failures.is_empty(), "{} of {count} vectors fail:\n{}", failures.len(), failures.join("\n"));
    assert_eq!(skipped, 5, "vectors skipped for their resource");
    assert!(count > 3900, "only {count} vectors");

    // Every operator is checked here or by its own module, and the list of
    // those without vectors is not out of date.
    for op in OPERATORS {
        assert_ne!(covered.contains(op.name), WITHOUT_VECTORS.contains(&op.name), "@{}", op.name);
    }
}
