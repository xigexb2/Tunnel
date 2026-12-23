//! The dependencies between the crates of the workspace, as `cargo
//! metadata` gives them, are the ones below. The graph is part of the
//! design: the crates at the bottom (`native`, `codec`, `types`) depend on
//! no other crate of the workspace, the crates that hold rule logic do not
//! see the engine, the connectors and the C API depend on the engine only
//! (and the nginx modules on what they share), and the fingerprint module
//! does not see the engine. A change to it is a change to this table, made
//! on purpose.
//!
//! Dev-dependencies are not checked: a test may compare with anything.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use modsecurity::internal::{JsonValue, parse_tree};

/// Each crate of the workspace, and the crates of the workspace it depends
/// on (normal and build dependencies, optional ones included).
const GRAPH: &[(&str, &[&str])] = &[
    ("modsecurity-native", &[]),
    ("modsecurity-codec", &[]),
    ("modsecurity-types", &[]),
    ("modsecurity-seclang", &[]),
    ("modsecurity-openapi", &[]),
    ("libinjection", &[]),
    ("client-fingerprint", &[]),
    ("modsecurity-transformations", &["modsecurity-codec"]),
    ("modsecurity-operators", &["libinjection", "modsecurity-codec", "modsecurity-native", "modsecurity-types"]),
    ("modsecurity-body", &["modsecurity-codec", "modsecurity-native", "modsecurity-types"]),
    ("modsecurity-collections", &["modsecurity-native", "modsecurity-types"]),
    (
        "modsecurity",
        &[
            "modsecurity-body",
            "modsecurity-codec",
            "modsecurity-collections",
            "modsecurity-native",
            "modsecurity-openapi",
            "modsecurity-operators",
            "modsecurity-seclang",
            "modsecurity-transformations",
            "modsecurity-types",
        ],
    ),
    ("modsecurity-capi", &["modsecurity"]),
    ("nginx-common", &[]),
    ("modsecurity-nginx", &["modsecurity", "nginx-common"]),
    ("nginx-fingerprint", &["client-fingerprint", "nginx-common"]),
    ("modsecurity-axum-example", &["modsecurity"]),
];

fn text(v: &JsonValue) -> String {
    String::from_utf8(v.as_str().expect("a string").to_vec()).expect("UTF-8")
}

fn array(v: Option<&JsonValue>) -> &[JsonValue] {
    match v {
        Some(JsonValue::Array(a)) => a,
        other => panic!("not an array: {other:?}"),
    }
}

#[test]
fn the_crates_depend_on_what_the_design_says() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");
    let out = Command::new(cargo)
        .args(["metadata", "--no-deps", "--format-version", "1", "--manifest-path", manifest])
        .output()
        .expect("cargo metadata runs");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let metadata = parse_tree(&out.stdout).expect("cargo metadata gives JSON");

    let packages = array(metadata.get("packages"));
    let names: BTreeSet<String> = packages.iter().map(|p| text(p.get("name").unwrap())).collect();
    let actual: BTreeMap<String, BTreeSet<String>> = packages
        .iter()
        .map(|p| {
            let deps = array(p.get("dependencies"))
                .iter()
                .filter(|d| d.get("kind").and_then(JsonValue::as_str) != Some(b"dev"))
                .map(|d| text(d.get("name").unwrap()))
                .filter(|name| names.contains(name))
                .collect();
            (text(p.get("name").unwrap()), deps)
        })
        .collect();
    let expected: BTreeMap<String, BTreeSet<String>> =
        GRAPH.iter().map(|(name, deps)| (name.to_string(), deps.iter().map(|d| d.to_string()).collect())).collect();

    // Compared crate by crate, for a message that names the edge.
    for (name, deps) in &actual {
        let Some(want) = expected.get(name) else {
            panic!("{name} is not in the table of this test: add it, with what it may depend on");
        };
        let extra: Vec<_> = deps.difference(want).collect();
        let missing: Vec<_> = want.difference(deps).collect();
        assert!(
            extra.is_empty() && missing.is_empty(),
            "{name}: depends on {extra:?} (not in the table), and not on {missing:?} (in the table)"
        );
    }
    let gone: Vec<_> = expected.keys().filter(|k| !actual.contains_key(*k)).collect();
    assert!(gone.is_empty(), "no longer in the workspace: {gone:?}");
}
