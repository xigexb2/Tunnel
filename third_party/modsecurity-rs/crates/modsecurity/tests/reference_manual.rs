//! The reference manual (`docs/reference-manual.md`) against the engine:
//! what the engine has is in the manual, and what the manual shows loads.

use std::collections::HashSet;

use modsecurity::RulesBuilder;
use modsecurity_operators::seclang_operator;
use modsecurity_seclang::setting::SETTINGS;
use modsecurity_transformations::Transformation;

const MANUAL: &str = include_str!("../../../docs/reference-manual.md");

/// The lines of the manual that are not in a code block.
fn prose() -> impl Iterator<Item = &'static str> {
    let mut code = false;
    MANUAL.lines().filter(move |line| {
        let fence = line.starts_with("```");
        code ^= fence;
        !code && !fence
    })
}

/// The entries (`### name`) of the section `## title`.
fn entries(title: &str) -> Vec<&'static str> {
    let section = prose().skip_while(|line| line.strip_prefix("## ") != Some(title)).skip(1);
    section.take_while(|line| !line.starts_with("## ")).filter_map(|line| line.strip_prefix("### ")).collect()
}

/// The anchor GitHub gives a heading.
fn anchor(heading: &str) -> String {
    let kept = heading.chars().filter(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | ' '));
    kept.collect::<String>().to_lowercase().replace(' ', "-")
}

/// A link is to a heading, and no two headings have one anchor (the link
/// would lead to the first of them).
#[test]
fn links_lead_to_a_heading() {
    let mut anchors = HashSet::new();
    for heading in prose().filter(|line| line.starts_with('#')) {
        let heading = heading.trim_start_matches('#').trim();
        assert!(anchors.insert(anchor(heading)), "two headings are {heading:?}");
    }
    for line in prose() {
        for link in line.split("](#").skip(1) {
            let to = link.split(')').next().unwrap();
            assert!(anchors.contains(to), "no heading for the link #{to}");
        }
    }
}

#[test]
fn every_directive_has_an_entry() {
    let entries = entries("Configuration directives");
    for (keyword, _) in SETTINGS {
        assert!(entries.contains(keyword), "{keyword} has no entry");
    }
    // The ones the grammar reads, not the table of settings.
    for entry in &entries {
        let loads_or_is_refused = SETTINGS.iter().any(|(keyword, _)| keyword == entry)
            || RulesBuilder::new().load(&format!("{entry}\n")).unwrap_err().to_string().contains("Line: 1");
        assert!(loads_or_is_refused, "{entry}");
    }
}

#[test]
fn every_transformation_has_an_entry() {
    let entries = entries("Transformation functions");
    for transformation in Transformation::ALL {
        assert!(entries.contains(&transformation.name()), "t:{} has no entry", transformation.name());
    }
    // `t:lua:FILE` is a script, not one of the list.
    for entry in entries.into_iter().filter(|entry| *entry != "lua") {
        assert!(Transformation::from_name(entry).is_some(), "t:{entry} is not a transformation");
    }
}

#[test]
fn every_operator_entry_is_an_operator() {
    for entry in entries("Operators") {
        assert!(seclang_operator(entry).is_some(), "@{entry} is not an operator");
    }
}

/// Every example loads as it is written: what follows `**Example:**` on
/// its line, and the code blocks of directives. One that names a file
/// fails for that file only, which is not there.
///
/// The page describes the default build: without one of its features, an
/// example that needs it is refused for that.
#[cfg(all(
    feature = "libxml2",
    feature = "lua",
    feature = "maxmind",
    feature = "lmdb",
    feature = "ssdeep",
    feature = "https-client",
    feature = "audit-log-encryption",
    feature = "openapi"
))]
#[test]
fn the_examples_load() {
    let inline = prose().filter_map(|line| line.strip_prefix("**Example:** `")?.strip_suffix('`'));
    let blocks =
        MANUAL.split("\n```").skip(1).step_by(2).filter_map(|block| block.split_once('\n')).map(|(_, text)| text);
    let directives = blocks.filter(|text| text.trim_start().starts_with("Sec") || text.starts_with("Include"));
    // Not the debug log: setting it opens the file, and would create it.
    let examples: Vec<&str> = inline.chain(directives).filter(|text| !text.starts_with("SecDebugLog ")).collect();
    assert!(examples.len() > 250, "{} examples found", examples.len());
    for example in examples {
        if let Err(error) = RulesBuilder::new().load(&format!("{example}\n")) {
            let error = error.to_string();
            let no_file = error.contains("Looking at: '") || error.contains("No such file or directory");
            assert!(no_file, "{example}\n{error}");
        }
    }
}
