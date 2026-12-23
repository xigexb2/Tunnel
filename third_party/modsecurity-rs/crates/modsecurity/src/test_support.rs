//! Helpers shared by the unit tests of the crate: a debug log kept in
//! memory, rule sets that write to one, and rules and variables built in
//! code.

pub use crate::actions::rule_action::RuleAction;
use crate::actions::seclang::RuleActions;
use crate::debug_log::Logger;
use crate::rule::{Rule, RuleKind};
use crate::rules_set::{Rules, RulesBuilder};
use crate::run_time_string::RunTimeString;
use crate::transaction::Transaction;
use std::sync::{Arc, Mutex};

/// The messages of a debug log kept in memory, with their levels
/// (`Logger::captured`).
#[derive(Debug, Default, Clone)]
pub struct Captured(Arc<Mutex<Vec<(u8, String)>>>);

impl Captured {
    pub fn push(&self, level: u8, message: &str) {
        self.0.lock().unwrap().push((level, message.to_string()));
    }

    /// The messages so far.
    pub fn messages(&self) -> Vec<String> {
        self.0.lock().unwrap().iter().map(|(_, m)| m.clone()).collect()
    }

    /// The messages so far, one `[level] message` line each.
    pub fn text(&self) -> String {
        self.0.lock().unwrap().iter().map(|(level, m)| format!("[{level}] {m}\n")).collect()
    }
}

/// A configuration whose debug log (level 9) is kept in memory, and the
/// messages of that log.
pub fn rules_with_log() -> (RulesBuilder, Captured) {
    let captured = Captured::default();
    let mut rules = RulesBuilder::new();
    rules.properties.debug_log = Logger::captured(captured.clone());
    (rules, captured)
}

/// The messages so far of the log of `rules` ([`rules_with_log`]).
pub fn log(rules: &Rules) -> Vec<String> {
    rules.properties.debug_log.captured_lines().expect("a captured log").messages()
}

pub fn rules() -> RulesBuilder {
    rules_with_log().0
}

/// The debug messages logged so far.
pub fn logs(t: &Transaction<'_>) -> Vec<String> {
    log(t.rules)
}

pub fn has_log(t: &Transaction<'_>, msg: &str) -> bool {
    logs(t).iter().any(|l| l == msg)
}

/// A `SecAction` with these actions.
pub fn rule(actions: Vec<RuleAction>) -> Rule {
    Rule::new(RuleActions { actions, ..Default::default() }, "test.conf", 1, RuleKind::SecAction)
}

pub fn rts(s: &str) -> RunTimeString {
    RunTimeString::from_text(s)
}

/// The status a `GET` of `uri` is answered with under `rules`, once the
/// request headers were processed; `None` when no rule intervened.
pub fn status_under(rules: &Rules, uri: impl AsRef<[u8]>) -> Option<u16> {
    let ms = crate::instance::ModSecurity::new();
    let mut t = Transaction::new(&ms, rules, None);
    t.process_uri(uri.as_ref(), b"GET", b"1.1");
    t.process_request_headers();
    t.intervention().map(|it| it.status)
}

/// The same under the configuration `conf`, with the rule engine on.
pub fn status_of(conf: &str, uri: impl AsRef<[u8]>) -> Option<u16> {
    let mut rules = RulesBuilder::new();
    rules.load(&format!("SecRuleEngine On\n{conf}")).unwrap_or_else(|e| panic!("{conf}: {e}"));
    let rules = rules.build();
    status_under(&rules, uri)
}
