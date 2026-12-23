//! The driver loads configurations, written in SecLang (`build.rs`) or in
//! JSON (`json.rs`), into a rule set of their own: the configuration
//! properties and the rules of every phase.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::parser::build::load_with;
use crate::parser::json;
use crate::phases::{NUMBER_OF_PHASES, Phase};
use crate::rule::{Id, Rule};
use crate::rules_set::RulesBuilder;
use crate::rules_set::entry::Entry;
use crate::rules_set::marker::Marker;
use crate::utils::https_client::{self, Request};
use crate::utils::system::io_reason;

/// The load stopped, with this error message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Failed(pub(crate) String);

pub(crate) type Res<T> = Result<T, Failed>;

/// A position in a configuration file, for error messages: the file (an
/// index in the driver's file names), and 1-based line and column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub file: usize,
    pub line: usize,
    pub column: usize,
}

/// Where the last `SecRule` lives: the rule at `index` of phase `phase`,
/// followed `depth` times through its chained children.
#[derive(Debug, Clone, Copy)]
struct LastRule {
    phase: Phase,
    index: usize,
    depth: usize,
}

/// One load of a configuration: the rule set it builds, and what only the
/// parsing needs.
pub struct Driver {
    /// The rules and the properties the configuration gives, merged into
    /// the rule set loading them once the whole load succeeded.
    pub(crate) rules: RulesBuilder,

    /// The file names referenced by the locations.
    filenames: Vec<String>,

    /// The files being loaded, each included by the one before it, by the
    /// one name each has ([`Driver::load_file`]).
    open_files: Vec<PathBuf>,

    /// The last `SecRule` added, which a chained rule attaches to.
    last_rule: Option<LastRule>,

    /// The ids of this load that no other rule may have
    /// ([`Entry::unique_id`]).
    ids: HashSet<Id>,

    /// The phases for which the rule set this driver loads into has a
    /// `SecDefaultAction` already: a second one is refused as within one
    /// load.
    pub(crate) default_actions_taken: [bool; NUMBER_OF_PHASES],
}

/// What the message of [`FileError::IncludesItself`] says after the name
/// of the file.
pub(crate) const INCLUDES_ITSELF: &str = "the file includes itself";

/// A file of rules that could not be loaded.
pub(crate) enum FileError {
    Unreadable(std::io::Error),
    /// The file is being loaded already: it includes itself, alone or
    /// through the files it includes, and its load would never end.
    IncludesItself,
    /// A directive of the file was refused.
    Refused(Failed),
}

/// Downloads the rules `url`, sending `key` as `SecRemoteRules` does (an
/// empty one is not sent).
pub(crate) fn download_rules(key: &str, url: &str) -> Result<Vec<u8>, String> {
    let key = Some(key).filter(|key| !key.is_empty());
    https_client::fetch(url, Request { key, body: None }).map_err(|e| format!("{url} - Failed to download: {e}"))
}

impl Driver {
    pub fn new() -> Self {
        Driver {
            rules: RulesBuilder::new(),
            filenames: Vec::new(),
            open_files: Vec::new(),
            last_rule: None,
            ids: HashSet::new(),
            default_actions_taken: [false; NUMBER_OF_PHASES],
        }
    }

    /// Whether a `SecDefaultAction` is set for `phase`, by this load or
    /// by the rule set it loads into.
    pub(crate) fn has_default_actions(&self, phase: Phase) -> bool {
        let phase = phase.index();
        self.default_actions_taken[phase] || !self.rules.properties.default_actions[phase].is_empty()
    }

    /// Loads the rules of the file at `path` in place: after the directives
    /// applied so far. A file named `*.json` holds a configuration written
    /// in JSON, any other one in SecLang.
    pub(crate) fn load_file(&mut self, path: &Path) -> Result<(), FileError> {
        let data = std::fs::read(path).map_err(FileError::Unreadable)?;
        // Two names of one file (a link, `rules/../main.conf`) are one.
        let file = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if self.open_files.contains(&file) {
            return Err(FileError::IncludesItself);
        }
        self.open_files.push(file);
        let name = self.add_filename(path.to_string_lossy().into_owned());
        let loaded =
            if json::is_json(path) { json::load(self, &data, name) } else { load_with(self, &data, name, true) };
        self.open_files.pop();
        loaded.map_err(FileError::Refused)
    }

    /// Records a file name and returns its index.
    pub(crate) fn add_filename(&mut self, name: String) -> usize {
        self.filenames.push(name);
        self.filenames.len() - 1
    }

    pub(crate) fn filename(&self, index: usize) -> &str {
        self.filenames.get(index).map(String::as_str).unwrap_or("")
    }

    /// Adds a `SecMarker` to every phase.
    pub fn add_sec_marker(&mut self, marker: &str, file_name: &str, line_number: usize) {
        for phase in Phase::ALL {
            self.rules.by_phase.insert(Entry::Marker(Marker::new(marker, file_name, line_number, phase)));
        }
    }

    /// Adds a `SecAction` rule (a `SecRule` or `SecRuleScript` is added by
    /// [`Self::add_sec_rule`], which also chains it).
    pub fn add_rule(&mut self, rule: Rule) {
        self.rules.by_phase.insert(Entry::Rule(Arc::new(rule)));
    }

    /// The next rule starts a chain of its own, also after a rule with the
    /// `chain` action.
    pub(crate) fn end_chain(&mut self) {
        self.last_rule = None;
    }

    /// Loads the configuration of the JSON document `rules`; `reference`
    /// names its origin in the messages.
    pub(crate) fn parse_json(&mut self, rules: &[u8], reference: &str) -> Res<()> {
        let file = self.add_reference(reference);
        json::load(self, rules, file)
    }

    /// Records the name of rules that are not read from a file: where
    /// their loader says they are from.
    fn add_reference(&mut self, reference: &str) -> usize {
        let name = if reference.is_empty() { "<<reference missing or not informed>>" } else { reference };
        self.add_filename(name.to_string())
    }

    /// The rule `last_rule` points to.
    fn last_rule_mut(&mut self) -> Option<&mut Rule> {
        let lr = self.last_rule?;
        let Entry::Rule(rule) = self.rules.by_phase.for_phase_mut(lr.phase).get_mut(lr.index)? else {
            return None;
        };
        // While parsing, the driver holds the only reference to its rules.
        let mut r = Arc::get_mut(rule)?;
        for _ in 0..lr.depth {
            r = r.next_in_chain_mut()?;
        }
        Some(r)
    }

    /// Adds a `SecRule` or `SecRuleScript`, or chains it to the previous
    /// one when that one has the `chain` action.
    pub fn add_sec_rule(&mut self, mut r: Rule) -> Result<(), String> {
        // A rule after one with the `chain` action continues that chain.
        if let Some(last) = self.last_rule_mut()
            && last.has_chain_action()
        {
            r.set_phase(last.phase());
            if r.has_disruptive_action() {
                return Err("Disruptive actions can only be specified by chain starter rules.".to_string());
            }
            last.chain_to(r);
            if let Some(lr) = self.last_rule.as_mut() {
                lr.depth += 1;
            }
            return Ok(());
        }

        // The rule must have an id (0 is one), used by no other rule.
        let Some(id) = r.id() else {
            return Err(format!("Rules must have an ID. File: {} at line: {}\n", r.file_name(), r.line_number()));
        };
        if !self.ids.insert(id) {
            return Err(format!("Rule id: {} is duplicated\n", id));
        }

        let phase = r.phase();
        self.rules.by_phase.insert(Entry::Rule(Arc::new(r)));
        let index = self.rules.by_phase.for_phase(phase).len() - 1;
        self.last_rule = Some(LastRule { phase, index, depth: 0 });
        Ok(())
    }

    /// Parses the rules in `f`; `reference` names their origin in the
    /// error messages. The error is the message of the first directive
    /// that was refused; the load stops there.
    #[cfg(test)]
    pub fn parse(&mut self, f: &str, reference: &str) -> Result<(), String> {
        self.parse_bytes(f.as_bytes(), reference).map_err(|failed| failed.0)
    }

    pub(crate) fn parse_bytes(&mut self, f: &[u8], reference: &str) -> Res<()> {
        self.parse_bytes_with(f, reference, true)
    }

    fn parse_bytes_with(&mut self, f: &[u8], reference: &str, whole_file: bool) -> Res<()> {
        self.last_rule = None;
        let file = self.add_reference(reference);
        load_with(self, f, file, whole_file)
    }

    /// `parse_bytes`, reading the statements of the top file one by one (the
    /// way used after a syntax error), for the tests.
    #[cfg(test)]
    pub(crate) fn parse_bytes_incremental(&mut self, f: &[u8], reference: &str) -> Res<()> {
        self.parse_bytes_with(f, reference, false)
    }

    /// Parses the rules of the file at `path`, which need not be UTF-8 (the
    /// messages show it with its invalid bytes replaced).
    pub(crate) fn parse_file(&mut self, path: &Path) -> Res<()> {
        self.load_file(path).map_err(|error| match error {
            FileError::Unreadable(e) => {
                Failed(format!("Failed to open the file: {}: {}\n", path.display(), io_reason(&e)))
            }
            FileError::IncludesItself => Failed(format!("{}: {INCLUDES_ITSELF}", path.display())),
            FileError::Refused(failed) => failed,
        })
    }

    /// The text of an error at `at`: where it is, the message `m` (with a
    /// space after it) and its context `c`.
    pub(crate) fn error_at(&self, at: Position, m: &str, c: &str) -> String {
        let space = if m.is_empty() { "" } else { " " };
        format!(
            "Rules error. File: {}. Line: {}. Column: {}. {m}{space}{c}",
            self.filename(at.file),
            at.line,
            at.column
        )
    }
}
