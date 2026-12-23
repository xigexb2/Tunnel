//! A configuration: loaded and merged by a [`RulesBuilder`], run as
//! [`Rules`] by `crate::eval`.

pub mod entry;
pub mod exceptions;
pub mod marker;
pub mod phases;
pub mod plan;
pub mod properties;
#[cfg(test)]
mod score_removal_tests;

use crate::debug_log::DebugLog;
use crate::parser::driver::{Driver, Res, download_rules};
use crate::rules_set::phases::RulesByPhase;
use crate::rules_set::plan::Plan;
use crate::rules_set::properties::RulesSetProperties;
use std::path::Path;

/// Rules that could not be loaded or merged.
///
/// The message holds every parser error the builder has collected so far,
/// as the C API reports them (`msc_rules_add*`): loading more rules after
/// an error reports the earlier errors again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError {
    message: String,
}

impl LoadError {
    /// The parser errors.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message.trim_end())
    }
}

impl std::error::Error for LoadError {}

/// A configuration being loaded: rules and settings are added to it, and
/// [`RulesBuilder::build`] makes the [`Rules`] that transactions run.
pub struct RulesBuilder {
    pub(crate) properties: RulesSetProperties,
    pub(crate) by_phase: RulesByPhase,
    /// The errors of the loads and merges that failed, one after the
    /// other (what the C API reports).
    errors: String,
}

/// A complete configuration, ready for transactions: the rules of every
/// phase, the configuration properties and the plan the rules are
/// evaluated by ([`plan`]). It does not change: to add rules, make a
/// builder of it again ([`Rules::into_builder`]).
pub struct Rules {
    pub(crate) properties: RulesSetProperties,
    pub(crate) by_phase: RulesByPhase,
    /// The errors of the builder, kept for [`Rules::into_builder`].
    errors: String,
    plan: Plan,
}

impl Default for RulesBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl RulesBuilder {
    pub fn new() -> Self {
        Self::with_properties(RulesSetProperties::new())
    }

    /// An empty configuration that writes its debug log to `custom_log`.
    pub fn with_debug_log(custom_log: Box<dyn DebugLog>) -> Self {
        Self::with_properties(RulesSetProperties::with_debug_log(custom_log))
    }

    fn with_properties(properties: RulesSetProperties) -> Self {
        // Before the server forks: its processes share the key.
        crate::challenge::make_process_key();
        RulesBuilder { properties, by_phase: RulesByPhase::default(), errors: String::new() }
    }

    /// The error of a failed load or merge: all the errors collected so
    /// far (as the C API reports them, see [`RulesBuilder::parser_error`]).
    fn failed<T>(&self) -> Result<T, LoadError> {
        Err(LoadError { message: self.errors.clone() })
    }

    /// Records `error` and fails.
    fn fail<T>(&mut self, error: &str) -> Result<T, LoadError> {
        self.errors.push_str(error);
        self.failed()
    }

    /// The parser errors collected so far (empty without errors).
    pub fn parser_error(&self) -> String {
        self.errors.clone()
    }

    /// Takes the parser errors collected so far.
    pub(crate) fn take_parser_error(&mut self) -> String {
        std::mem::take(&mut self.errors)
    }

    /// Adds what `parse` loads, when nothing of it is refused.
    fn add(&mut self, parse: impl FnOnce(&mut Driver) -> Res<()>) -> Result<usize, LoadError> {
        let mut driver = Driver::new();
        driver.default_actions_taken = self.properties.default_actions.each_ref().map(|list| !list.is_empty());
        match parse(&mut driver) {
            Ok(()) => self.append(driver.rules),
            Err(failed) => self.fail(&failed.0),
        }
    }

    /// Loads the rules of a file. Returns the number of rules loaded.
    pub fn load_from_uri(&mut self, uri: &str) -> Result<usize, LoadError> {
        self.load_file(Path::new(uri))
    }

    /// Loads the rules of the file at `path`, which need not be UTF-8 (the
    /// messages show it with its invalid bytes replaced). Returns the number
    /// of rules loaded.
    pub fn load_file(&mut self, path: &Path) -> Result<usize, LoadError> {
        self.add(|driver| driver.parse_file(path))
    }

    /// Loads rules from text; `reference` names their origin in messages
    /// (a file name or URL). Returns the number of rules loaded.
    pub fn load_with_ref(&mut self, rules: &str, reference: &str) -> Result<usize, LoadError> {
        self.load_bytes(rules.as_bytes(), reference)
    }

    /// Loads rules from bytes, which need not be UTF-8: a rule can match
    /// any byte (`@rx \xe9` written in Latin-1, for example). `reference`
    /// names their origin in messages (a file name or URL). Returns the
    /// number of rules loaded.
    pub fn load_bytes(&mut self, rules: &[u8], reference: &str) -> Result<usize, LoadError> {
        self.add(|driver| driver.parse_bytes(rules, reference))
    }

    /// Loads a configuration written in JSON
    /// (`docs/json-configuration.md`), as a file named `*.json` is loaded;
    /// `reference` names its origin in messages (relative paths in it are
    /// looked for from there). Returns the number of rules loaded.
    pub fn load_json(&mut self, rules: &[u8], reference: &str) -> Result<usize, LoadError> {
        self.add(|driver| driver.parse_json(rules, reference))
    }

    /// Downloads rules from `uri`, sending `key` as `SecRemoteRules` does,
    /// and loads them. Returns the number of rules loaded.
    pub fn load_remote(&mut self, key: &str, uri: &str) -> Result<usize, LoadError> {
        match download_rules(key, uri) {
            Ok(rules) => self.load_bytes(&rules, uri),
            Err(error) => self.fail(&format!("{error}\n")),
        }
    }

    /// Loads rules from text. Returns the number of rules loaded.
    pub fn load(&mut self, plain_rules: &str) -> Result<usize, LoadError> {
        self.load_with_ref(plain_rules, "")
    }

    /// Appends the rules of `from` and merges its settings. Returns the
    /// number of rules appended. The settings are merged even when the
    /// rules could not be (a duplicated id), and a failure to merge them is
    /// only recorded in the parser errors.
    pub fn merge(&mut self, from: &Rules) -> Result<usize, LoadError> {
        let appended = self.by_phase.append(&from.by_phase);
        if let Err(e) = &appended {
            self.errors.push_str(e);
        }
        if let Err(e) = self.properties.merge(&from.properties) {
            self.errors.push_str(&e);
        }
        appended.or_else(|_| self.failed())
    }

    /// Appends what a load parsed: a later piece of this configuration.
    /// What it sets replaces what an earlier piece set. A piece whose
    /// rules cannot be appended (a duplicated id) sets nothing.
    fn append(&mut self, loaded: RulesBuilder) -> Result<usize, LoadError> {
        let appended = match self.by_phase.append(&loaded.by_phase) {
            Ok(appended) => appended,
            Err(e) => return self.fail(&e),
        };
        if let Err(e) = self.properties.extend(&loaded.properties) {
            self.errors.push_str(&e);
        }
        Ok(appended)
    }

    /// The rules, with their plan compiled.
    pub fn build(self) -> Rules {
        let plan = Plan::compile(&self);
        Rules { properties: self.properties, by_phase: self.by_phase, errors: self.errors, plan }
    }

    pub fn dump(&self) {
        self.by_phase.dump();
    }
}

impl Rules {
    /// A builder with these rules, to add more (the plan is compiled again
    /// by [`RulesBuilder::build`]).
    pub fn into_builder(self) -> RulesBuilder {
        RulesBuilder { properties: self.properties, by_phase: self.by_phase, errors: self.errors }
    }

    /// The plan the rules are evaluated by.
    pub(crate) fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Writes `msg` to the debug log for the transaction `id` handling
    /// `uri`.
    pub(crate) fn debug(&self, level: u8, id: &str, uri: &str, msg: &str) {
        self.properties.debug_log.write(level, id, uri, msg);
    }

    pub fn dump(&self) {
        self.by_phase.dump();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phases::Phase;
    use crate::transaction::Transaction;

    /// The plan of built rules has a step for each of their rules, also
    /// when more are loaded or merged into a builder made of them.
    #[test]
    fn the_plan_is_the_one_of_the_rules_built() {
        let steps = |rules: &Rules| rules.plan().for_phase(Phase::RequestHeaders).len();
        let mut rules = RulesBuilder::new();
        rules.load("SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=1\"\n").unwrap();
        let rules = rules.build();
        assert_eq!(steps(&rules), 1);

        let mut rules = rules.into_builder();
        rules.load("SecAction \"id:2,phase:1,pass,nolog\"\n").unwrap();
        let mut other = RulesBuilder::new();
        other.load("SecAction \"id:3,phase:1,pass,nolog\"\n").unwrap();
        rules.merge(&other.build()).unwrap();
        assert_eq!(steps(&rules.build()), 3);
    }

    #[test]
    fn load_errors() {
        let mut rules = RulesBuilder::new();
        assert_eq!(rules.load("SecRuleEngine On\n"), Ok(0));

        let first = rules.load("SecRuleEngine Maybe\n").unwrap_err();
        assert!(first.message().starts_with("Rules error. "), "{first}");
        // Display leaves out the trailing whitespace.
        assert_eq!(first.to_string(), first.message().trim_end());
        assert_eq!(rules.parser_error(), first.message());

        // The errors accumulate, as with msc_rules_add.
        let second = rules.load("SecNoSuchDirective\n").unwrap_err();
        assert!(second.message().starts_with(first.message()));
        assert!(second.message().len() > first.message().len());

        let boxed: Box<dyn std::error::Error> = Box::new(second);
        assert!(!boxed.to_string().is_empty());
    }

    /// A remote load that fails says why. (The error used to be dropped:
    /// the `LoadError` could be empty.)
    #[test]
    fn a_failed_remote_load_says_why() {
        let mut rules = RulesBuilder::new();
        let error = rules.load_remote("key", "nosuchscheme://localhost/rules.conf").unwrap_err();
        assert!(error.message().starts_with("nosuchscheme://localhost/rules.conf - Failed to download: "), "{error}");
        assert!(
            error.message().len() > "nosuchscheme://localhost/rules.conf - Failed to download: \n".len(),
            "{error}"
        );
        assert_eq!(rules.parser_error(), error.message());
    }

    /// A Latin-1 rule: `@rx \xe9t\xe9` ("été" in Latin-1).
    const LATIN1_RULES: &[u8] = b"SecRuleEngine On\nSecRule ARGS \"@rx \xe9t\xe9\" \"id:1,phase:1,deny,status:403\"\n";

    /// The status a `GET` of `uri` is denied with.
    fn denied(rules: &Rules, uri: &[u8]) -> Option<u16> {
        let ms = crate::ModSecurity::new();
        let mut t = Transaction::new(&ms, rules, None);
        t.process_connection("127.0.0.1", 1, "127.0.0.1", 80);
        t.process_uri(uri, b"GET", b"1.1");
        t.process_request_headers();
        t.intervention().map(|it| it.status)
    }

    #[test]
    fn rules_that_are_not_utf8_load_and_match_their_bytes() {
        let mut rules = RulesBuilder::new();
        assert_eq!(rules.load_bytes(LATIN1_RULES, "latin1.conf"), Ok(1));
        let rules = rules.build();
        assert_eq!(denied(&rules, b"/?a=%E9t%E9"), Some(403));
        assert_eq!(denied(&rules, b"/?a=%C3%A9t%C3%A9"), None);
    }

    #[test]
    fn a_file_of_rules_that_are_not_utf8_at_a_path_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("modsec-latin1-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(std::ffi::OsStr::from_bytes(b"r\xe8gles.conf"));
        std::fs::write(&path, LATIN1_RULES).unwrap();

        let mut rules = RulesBuilder::new();
        let loaded = rules.load_file(&path);
        let missing = RulesBuilder::new().load_file(&dir.join(std::ffi::OsStr::from_bytes(b"absent\xe8.conf")));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(loaded, Ok(1));
        let rules = rules.build();
        assert_eq!(denied(&rules, b"/?a=%E9t%E9"), Some(403));
        let missing = missing.unwrap_err();
        assert!(missing.message().starts_with("Failed to open the file: "), "{missing}");
        assert!(missing.message().ends_with("absent\u{fffd}.conf: No such file or directory\n"), "{missing}");
    }

    /// A rules file is whatever can be read: a pipe, a device. (It had to
    /// be a regular file, but an included one did not.)
    #[test]
    fn a_rules_file_that_is_not_a_regular_file() {
        assert_eq!(RulesBuilder::new().load_from_uri("/dev/null"), Ok(0));
        let error = RulesBuilder::new().load_from_uri("/").unwrap_err();
        assert_eq!(error.message(), "Failed to open the file: /: Is a directory\n");
    }

    /// The status of the intervention after phase 2 for `/?a=x`.
    fn status_of(rules: &Rules) -> Option<u16> {
        let ms = crate::ModSecurity::new();
        let mut t = Transaction::new(&ms, rules, None);
        t.process_uri(b"/?a=x", b"GET", b"1.1");
        t.process_request_headers();
        t.process_request_body();
        t.intervention().map(|it| it.status)
    }

    /// A `skipAfter` whose marker is not found skips the rest of its phase
    /// only.
    #[test]
    fn a_skip_after_without_its_marker_ends_with_the_phase() {
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecAction \"id:1,phase:1,pass,nolog,skipAfter:NOWHERE\"\n\
                 SecRule ARGS \"@rx x\" \"id:2,phase:1,deny,status:401\"\n\
                 SecRule ARGS \"@rx x\" \"id:3,phase:2,deny,status:403\"\n",
            )
            .unwrap();
        // Rule 2 is skipped; rule 3, in the next phase, is not.
        let rules = rules.build();
        assert_eq!(status_of(&rules), Some(403));
    }

    /// `ctl:ruleRemoveById` removes rules as `SecRuleRemoveById` does: the
    /// first rule of a chain with the chain, any kind of rule. The id of a
    /// rule inside a chain removes nothing (it made the chain match).
    #[test]
    fn ctl_rule_remove_by_id_removes_what_sec_rule_remove_by_id_removes() {
        let load = |rules_text: &str| {
            let mut rules = RulesBuilder::new();
            rules.load(&format!("SecRuleEngine On\n{rules_text}")).unwrap();
            let rules = rules.build();
            status_of(&rules)
        };
        let chain = "SecRule ARGS \"@rx x\" \"id:10,phase:2,deny,status:403,chain\"\n\
                     SecRule ARGS \"@rx nomatch\" \"id:11\"\n";
        assert_eq!(load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=11\"\n{chain}")), None);
        let chain_matches = chain.replace("nomatch", "x");
        assert_eq!(
            load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=11\"\n{chain_matches}")),
            Some(403)
        );
        assert_eq!(
            load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=10\"\n{chain_matches}")),
            None
        );
        let action = "SecAction \"id:2,phase:1,deny,status:403\"\n";
        assert_eq!(load(action), Some(403));
        assert_eq!(load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=2\"\n{action}")), None);
    }

    /// A `skip` that goes beyond the end of its phase does not skip rules
    /// of the next phase.
    #[test]
    fn a_skip_ends_with_its_phase() {
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecAction \"id:1,phase:1,pass,nolog,skip:5\"\n\
                 SecRule ARGS \"@rx x\" \"id:2,phase:1,deny,status:401\"\n\
                 SecRule ARGS \"@rx x\" \"id:3,phase:2,deny,status:403\"\n",
            )
            .unwrap();
        // Rule 2 is skipped; rule 3, in the next phase, is not.
        let rules = rules.build();
        assert_eq!(status_of(&rules), Some(403));
    }

    /// A marker before the skipping rule does not end the skip, and is not
    /// looked for in the next phase, where it comes after rule 3.
    #[test]
    fn a_skip_after_does_not_reach_a_marker_of_a_later_phase() {
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecRule ARGS \"@rx x\" \"id:3,phase:2,deny,status:403\"\n\
                 SecMarker END\n\
                 SecAction \"id:1,phase:1,pass,nolog,skipAfter:END\"\n",
            )
            .unwrap();
        let rules = rules.build();
        assert_eq!(status_of(&rules), Some(403));
    }

    /// A merged rule set keeps the `SecDefaultAction` of the configuration
    /// it is merged into for a phase that has one, and takes the other's
    /// for the other phases.
    #[test]
    fn merged_default_actions_come_from_one_configuration() {
        let rule = "SecRuleEngine On\nSecRule ARGS \"@rx x\" \"id:1,phase:2,block\"\n";
        let mut child = RulesBuilder::new();
        child.load(&format!("SecDefaultAction \"phase:2,log,deny,status:403\"\n{rule}")).unwrap();
        let mut parent = RulesBuilder::new();
        parent.load("SecDefaultAction \"phase:2,log,pass\"\n").unwrap();
        let parent = parent.build();
        child.merge(&parent).unwrap();
        let child = child.build();
        assert_eq!(status_of(&child), Some(403));
        assert_eq!(child.properties.default_actions[Phase::RequestBody.index()].actions.len(), 3, "log, deny, status");

        // Without one of its own, the child takes the parent's.
        let mut child = RulesBuilder::new();
        child.load(rule).unwrap();
        let mut parent = RulesBuilder::new();
        parent.load("SecDefaultAction \"phase:2,log,deny,status:401\"\n").unwrap();
        let parent = parent.build();
        child.merge(&parent).unwrap();
        let child = child.build();
        assert_eq!(status_of(&child), Some(401));
    }

    /// A configuration loaded in pieces into one rule set (several
    /// `modsecurity_rules*` directives of one nginx context) is one
    /// configuration: a later setting replaces an earlier one, as in one
    /// file, and a piece that fails to load changes nothing.
    #[test]
    fn a_later_load_replaces_the_settings_of_an_earlier_one() {
        let deny = "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,status:403\"\n";
        let loaded = |pieces: &[&str]| {
            let mut rules = RulesBuilder::new();
            for piece in pieces {
                rules.load(piece).unwrap();
            }
            status_of(&rules.build())
        };
        assert_eq!(loaded(&["SecRuleEngine DetectionOnly\n", &format!("SecRuleEngine On\n{deny}")]), Some(403));
        assert_eq!(loaded(&[&format!("SecRuleEngine On\n{deny}"), "SecRuleEngine DetectionOnly\n"]), None);
        // A limit too: with two arguments kept, rule 2 sees two.
        let two = "SecArgumentsLimit 1\nSecRule &ARGS \"@eq 1\" \"id:2,phase:1,deny,status:403\"\n";
        assert_eq!(loaded(&["SecRuleEngine On\nSecArgumentsLimit 1000\n", two]), Some(403));

        // The second piece has a rule with the id of the first: it fails,
        // and neither its `SecRuleEngine Off` nor its other rule is taken.
        let mut rules = RulesBuilder::new();
        rules.load(&format!("SecRuleEngine On\n{deny}")).unwrap();
        rules.load(&format!("SecRuleEngine Off\nSecAction \"id:9,phase:1,allow\"\n{deny}")).unwrap_err();
        assert_eq!(status_of(&rules.build()), Some(403));

        // A configuration merged into another (a location into its server)
        // keeps what it sets.
        let mut inner = RulesBuilder::new();
        inner.load(&format!("SecRuleEngine On\n{deny}")).unwrap();
        let mut outer = RulesBuilder::new();
        outer.load("SecRuleEngine DetectionOnly\n").unwrap();
        inner.merge(&outer.build()).unwrap();
        assert_eq!(status_of(&inner.build()), Some(403));
    }

    /// A second `SecDefaultAction` for a phase is refused in a later load
    /// into the same rule set as it is within one load.
    #[test]
    fn default_actions_once_per_phase_across_loads() {
        let mut rules = RulesBuilder::new();
        rules.load("SecDefaultAction \"phase:2,log,deny,status:403\"\n").unwrap();
        // Another phase is fine.
        rules.load("SecDefaultAction \"phase:1,log,pass\"\n").unwrap();
        let error = rules.load("SecDefaultAction \"phase:2,log,pass\"\n").unwrap_err();
        assert!(
            error.message().contains(
                "SecDefaultActions can only be placed once per phase and configuration context. Phase 2 was informed already."
            ),
            "{error}"
        );
        // The first one stays.
        rules.load("SecRuleEngine On\nSecRule ARGS \"@rx x\" \"id:1,phase:2,block\"\n").unwrap();
        let rules = rules.build();
        assert_eq!(status_of(&rules), Some(403));
    }
}
