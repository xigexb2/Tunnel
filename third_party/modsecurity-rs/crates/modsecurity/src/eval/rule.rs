//! One rule being evaluated, of any kind: [`RuleRun`].

use crate::actions::transformation::Transformation;
use crate::intervention::InterventionLog;
use crate::lua::Lua;
use crate::rule::message::RuleMessage;
use crate::rule::{LogPoint, Rule, RuleKind, TransformationPath, TransformationResults};
use crate::rules_set::plan::Link;
use crate::transaction::Transaction;
use crate::utils::string::limit_to;
use modsecurity_transformations::{Buffers, Classes};
use std::cmp::Ordering;

/// The messages kept and logged for one `multiMatch` rule in a
/// transaction; one more says that further matches are not logged.
const MULTI_MATCH_MESSAGES: usize = 100;

/// Evaluates `rule` with a new rule message. `chain` is the plan of the
/// rule and of the rules chained to it. Returns whether it matched.
pub(crate) fn run<'a>(rule: &'a Rule, chain: &'a [Link], t: &mut Transaction<'a>) -> bool {
    let mut rm = RuleMessage::new(rule);
    RuleRun::new(rule, chain, t, &mut rm).run()
}

/// The evaluation of one rule: the rule, its plan, the transaction, and the
/// message the rules of its chain write to.
pub(super) struct RuleRun<'r, 'a> {
    pub(super) rule: &'a Rule,
    /// The plan of the rule.
    pub(super) link: &'a Link,
    /// The plan of the rules chained to it.
    pub(super) chained: &'a [Link],
    pub(super) t: &'r mut Transaction<'a>,
    pub(super) rm: &'r mut RuleMessage<'a>,
}

impl<'r, 'a> RuleRun<'r, 'a> {
    pub(super) fn new(
        rule: &'a Rule,
        chain: &'a [Link],
        t: &'r mut Transaction<'a>,
        rm: &'r mut RuleMessage<'a>,
    ) -> Self {
        let (link, chained) = chain.split_first().expect("the plan of the rule");
        RuleRun { rule, link, chained, t, rm }
    }

    /// Evaluates the rule according to its kind.
    pub(super) fn run(&mut self) -> bool {
        match self.rule.kind() {
            RuleKind::SecRule(r) => self.sec_rule(r),
            RuleKind::SecAction => self.sec_action(),
            RuleKind::SecRuleScript(s) => self.script(s),
        }
    }

    /// A `SecAction`: runs its actions and logs it. It always matches.
    fn sec_action(&mut self) -> bool {
        crate::ms_dbg!(self.t, 4, "(Rule: {}) Executing unconditional rule...", self.rule.logged_id());
        self.run_actions_on_match();
        self.run_actions_on_chain_match();
        self.log(LogPoint::UnconditionalEnd);
        true
    }

    /// A `SecRuleScript`: it matches when the script's `main` returns a
    /// non empty string (or number), and the rules chained to it match,
    /// as a `SecRule`. Its `setvar`s run when the script matched, as a
    /// `SecRule`'s run when its operator does. (It keeps the matched
    /// values of the rule before it.)
    fn script(&mut self, script: &Lua) -> bool {
        crate::ms_dbg!(self.t, 4, " Executing script: {}.", script.name());
        if !script.run(self.t, None) {
            return false;
        }
        self.run_actions_on_match();
        if !self.run_chained() {
            return false;
        }
        self.run_actions_on_chain_match();
        // Its message, as a matching `SecRule` writes it.
        self.log(LogPoint::RuleEnd);
        true
    }

    /// When the rule has the `chain` action, evaluates the rule chained to
    /// it (and so the rest of the chain); whether it matched. A rule with
    /// nothing chained matches.
    pub(super) fn run_chained(&mut self) -> bool {
        let rule = self.rule;
        if !rule.has_chain_action() {
            return true;
        }
        let Some(child) = rule.next_in_chain() else {
            // A rule marked as chained without a rule after it does not match.
            crate::ms_dbg!(self.t, 4, "Rule is marked as chained but there isn't a subsequent rule.");
            return false;
        };
        crate::ms_dbg!(self.t, 4, "Executing chained rule.");
        self.t.eval.chained_rule_parents.push(rule);
        let matched = RuleRun::new(child, self.chained, self.t, self.rm).run();
        self.t.eval.chained_rule_parents.pop();
        matched
    }

    /// Applies `chain` (the transformations of the rule's [`Link`]) to
    /// `input`, whose bytes are of the kinds `input_classes`.
    ///
    /// `ret` is cleared first; the buffer of its last value is reused, and
    /// `buffers` is where a transformation writes a new value. The
    /// path of the final value (without `multiMatch`) is
    /// [`TransformationPath::Full`]: the path of the rule's [`Link`].
    pub(super) fn transform(
        &self,
        chain: &[Transformation],
        input: &[u8],
        input_classes: Classes,
        ret: &mut TransformationResults,
        buffers: &mut Buffers,
    ) {
        let t = &*self.t;
        let multi_match = self.rule.has_multi_match();
        let mut value = match ret.pop() {
            Some((mut v, _)) => {
                v.clear();
                v.extend_from_slice(input);
                v
            }
            None => input.to_vec(),
        };
        ret.clear();
        let mut nth = 0;

        if multi_match {
            // The original value is inspected too.
            ret.push((value.clone(), TransformationPath::Step(String::new())));
        }

        // The kinds of bytes of the value say which transformations would
        // give it back unchanged: those do not run. The value is read for
        // its kinds again when a transformation asks after one that ran.
        let context = Transformation::context(t);
        let mut classes = Some(input_classes);
        for a in chain {
            if !a.leaves_unchanged(*classes.get_or_insert_with(|| Classes::of(&value))) {
                a.apply(&mut value, buffers, &context, Some(t));
                classes = None;
            }
            // With multiMatch, every value a transformation produced is
            // inspected: the ones that differ from the value before it.
            if multi_match && ret.last().is_some_and(|(before, _)| *before != value) {
                ret.push((value.clone(), TransformationPath::Step(a.name().to_string())));
                nth += 1;
            }
            crate::ms_dbg!(t, 9, " T ({}) {}: \"{}\"", nth, a.name(), String::from_utf8_lossy(&limit_to(80, &value)));
        }

        if multi_match {
            crate::ms_dbg!(t, 9, "multiMatch is enabled. {} values to be tested.", ret.len());
        } else {
            ret.push((value, TransformationPath::Full));
        }
    }

    /// Reports the message when `point` is where this rule's message is
    /// logged: keeps it in the transaction when one of its two switches is
    /// on (`RuleMessage::server_logged`, `audit_logged`), and sends it to
    /// the server log when that switch is on.
    ///
    /// The line of a rule that interrupts is the log of the intervention,
    /// which the caller of the transaction writes: for a rule with `nolog`
    /// the intervention is handed out with an empty log.
    pub(super) fn log(&mut self, point: LogPoint) {
        let rule = self.rule;
        let multi_match = rule.has_multi_match();
        let (server_log, audit_log) = (self.rm.server_logged(), self.rm.audit_logged());
        // The actions of the chain have run (those of its first rule
        // last): the message is complete, and what they said about the
        // server log is final.
        if point != LogPoint::EachMatch && !rule.continues_chain() && self.rm.is_disruptive {
            let log = if server_log {
                let (before_code, after_code) = self.rm.log_around_code(self.t);
                InterventionLog::RuleMessage { before_code, after_code }
            } else {
                InterventionLog::None
            };
            self.t.outcome.intervention.set_log(log);
        }
        let reported = server_log || audit_log;
        let logged_here = match point {
            LogPoint::EachMatch => multi_match && reported,
            LogPoint::RuleEnd => !multi_match && reported && !rule.continues_chain(),
            // A `SecAction` is logged only when it has a `block` or a
            // message.
            LogPoint::UnconditionalEnd => !multi_match && reported && (rule.has_block() || !self.rm.message.is_empty()),
        };
        if !logged_here {
            return;
        }
        if point != LogPoint::EachMatch {
            self.keep(self.rm.clone());
            return;
        }
        // The client chooses how many values match a `multiMatch` rule,
        // so its messages are bounded; its other actions run for every
        // match. The messages of the rule being evaluated (of its chain:
        // they are those of the first rule) are the last ones kept.
        let kept = self.t.outcome.rule_messages.iter().rev().take(MULTI_MATCH_MESSAGES + 1);
        match kept.take_while(|m| std::ptr::eq(m.rule, self.rm.rule)).count().cmp(&MULTI_MATCH_MESSAGES) {
            Ordering::Less => self.keep(self.rm.clone()),
            Ordering::Equal => self.keep(self.rm.further_matches_not_logged(MULTI_MATCH_MESSAGES)),
            Ordering::Greater => {}
        }
        // The next match of the rule starts a message of its own.
        self.rm.start_next_match();
    }

    /// Keeps a message in the transaction, and sends it to the server log
    /// when it goes there (the line of a rule that interrupts is the log
    /// of the intervention).
    fn keep(&mut self, message: RuleMessage<'a>) {
        if message.server_logged() && !message.is_disruptive {
            self.t.server_log(&message);
        }
        self.t.outcome.rule_messages.push(message);
    }
}
