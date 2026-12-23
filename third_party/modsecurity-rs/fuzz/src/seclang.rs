//! Loads arbitrary bytes as a SecLang configuration.
//!
//! Directives that read or write files, or use the network, are skipped
//! (`Include`, logs, `...FromFile`, scripts, ...): a configuration that
//! names one is not loaded.

use modsecurity::RulesBuilder;

/// Words (lower case) of the directives, operators and actions that touch
/// files or the network when a configuration is loaded.
pub const OUTSIDE: &[&str] = &[
    "include",
    "remoterules",
    "debuglog",
    "auditlog",
    "geolookupdb",
    "asnlookupdb",
    "openapispec",
    "challengekey",
    "unicodemapfile",
    "fromfile",
    "ipmatchf",
    "@pmf",
    "inspectfile",
    "exec",
    "t:lua",
    "rulescript",
    "validatedtd",
    "validateschema",
    "uploaddir",
    "datadir",
    "tmpdir",
    "fuzzyhash",
];

/// Runs one input.
pub fn run(data: &[u8]) {
    let lower = data.to_ascii_lowercase();
    if OUTSIDE.iter().any(|w| lower.windows(w.len()).any(|x| x == w.as_bytes())) {
        return;
    }
    let text = String::from_utf8_lossy(data);
    let mut rules = RulesBuilder::new();
    let _ = rules.load_with_ref(&text, "fuzz");
}
