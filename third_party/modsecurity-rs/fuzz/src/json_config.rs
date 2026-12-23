//! Loads arbitrary bytes as a configuration written in JSON.
//!
//! A document that names what reads or writes files, or uses the network,
//! when it is loaded is not loaded: the words of [`crate::seclang`], as
//! JSON writes them. Neither is one with a `\u` escape, which could write
//! such a word without its letters.

use modsecurity::RulesBuilder;

/// The words (lower case) that are written otherwise here than in SecLang
/// (`@pmf`, `t:lua`), and the escape.
const OUTSIDE: &[&str] = &["\\u", "pmf", "lua"];

/// Runs one input.
pub fn run(data: &[u8]) {
    let lower = data.to_ascii_lowercase();
    let has = |w: &&str| lower.windows(w.len()).any(|x| x == w.as_bytes());
    if OUTSIDE.iter().any(has) || crate::seclang::OUTSIDE.iter().any(has) {
        return;
    }
    let mut rules = RulesBuilder::new();
    let _ = rules.load_json(data, "fuzz");
}
