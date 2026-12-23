//! The test vectors of the original project
//! (`test/test-cases/secrules-language-tests/transformations/*.json`), run
//! on this crate alone.
//!
//! The engine's `unit_tests` runner runs them too, through the `t:` action
//! of a rule; this test runs them without the engine, so that a change in
//! the crate is checked by the crate's own tests.

use std::collections::BTreeSet;

use modsecurity_transformations::{Buffers, Context, Transformation};

#[path = "../../../test/vectors/read.rs"]
mod vectors;

/// Transformations without vectors upstream: the crate's unit tests cover
/// them (`simple_kinds` in `lib.rs`; `digest.rs` for `t:sha256`, which
/// upstream does not have; the files of [`SUPERSEDED`]).
const WITHOUT_VECTORS: &[Transformation] = &[
    Transformation::None,
    Transformation::Sha256,
    Transformation::UpperCase,
    Transformation::Base64Decode,
    Transformation::Base64DecodeExt,
];

/// The files that libmodsecurity no longer runs (since 3.0.19): its cases
/// in `test/test-cases/unit`, which the engine's `unit_tests` runs,
/// replace them.
const SUPERSEDED: &[&str] = &["base64Decode.json", "base64DecodeExt.json"];

/// The vectors of a transformation that is not one of this crate's
/// (libmodsecurity does not have it either).
const NOT_HERE: &str = "phpArgsNames";

#[test]
fn upstream_vectors() {
    // Kept from one vector to the next, as the engine keeps it.
    let mut buffers = Buffers::default();
    let mut covered = BTreeSet::new();
    let mut failures = Vec::new();
    let mut count = 0;
    for (file, i, vector) in vectors::read("transformations") {
        if SUPERSEDED.contains(&file.as_str()) {
            continue;
        }
        assert_eq!(vectors::text(&vector, "type"), b"tfn", "{file} #{i}");
        let name = String::from_utf8(vectors::text(&vector, "name")).unwrap();
        if name == NOT_HERE {
            continue;
        }
        // The suite's own spelling of `cmdLine`.
        let rule_name = if name == "cmd_line" { "cmdLine" } else { &name };
        let t = Transformation::from_name(rule_name).unwrap_or_else(|| panic!("{file} #{i}: no t:{name}"));
        covered.insert(t.name());
        count += 1;

        let input = vectors::bytes(&vector, "input");
        let expected = vectors::bytes(&vector, "output");
        let mut value = input.clone();
        t.apply(&mut value, &mut buffers, &Context::default());
        if value != expected {
            failures.push(format!(
                "{file} #{i}: t:{name} of \"{}\"\n  expected \"{}\"\n       got \"{}\"",
                input.escape_ascii(),
                expected.escape_ascii(),
                value.escape_ascii()
            ));
        }
    }
    assert!(failures.is_empty(), "{} of {count} vectors fail:\n{}", failures.len(), failures.join("\n"));

    // Every transformation is checked here or by the unit tests, and the
    // list of those without vectors is not out of date.
    for &t in Transformation::ALL {
        let has_vectors = covered.contains(t.name());
        assert_ne!(has_vectors, WITHOUT_VECTORS.contains(&t), "t:{}", t.name());
    }
    assert!(count > 300, "only {count} vectors");
}
