//! The plan of a rule set: what its rules do, worked out once.
//!
//! A rule alone does not say what runs. Its transformations depend on the
//! `SecDefaultAction` of its phase and on `SecRuleUpdateActionById`; its
//! targets on `SecRuleUpdateTargetById`, `...ByTag` and `...ByMsg`; and
//! `SecRuleRemoveById`, `...ByTag` and `...ByMsg` decide whether it runs
//! at all. All of these are directives of the rule set, so the answer is
//! the same for every transaction: [`Plan::compile`] works it out when
//! the rule set is built (`RulesBuilder::build`) and the evaluation
//! follows the plan.
//!
//! What a transaction changes while it runs (`ctl:ruleRemoveById`,
//! `ctl:ruleRemoveTargetById`, ...) is still looked at during the
//! evaluation.
//!
//! The plan also says what the evaluation of a rule leaves out because no
//! one can tell: a plain value, for a rule that cannot match one
//! ([`Link::skips_plain`]); a test of a `TX` variable that does not match
//! ([`TxTest`]); the description of a match that no log reports
//! ([`Link::unreported`]). Each is decided from the rule alone, whatever
//! the other rules do. The debug log can tell, so a rule set that logs its
//! rules leaves nothing out: at level 9 every rule is evaluated in full.

use std::sync::Arc;

use crate::actions::rule_action::RuleAction;
use crate::actions::set_var::SetVar;
use crate::actions::transformation::Transformation;
use crate::phases::{NUMBER_OF_PHASES, Phase};
use crate::rule::sec_rule::SecRule;
use crate::rule::{Id, Rule, RuleKind, Stage, stage};
use crate::rules_set::RulesBuilder;
use crate::rules_set::entry::Entry;
use crate::rules_set::exceptions::TargetUpdate;
use crate::variables::variable::{TxRead, Variable};
use crate::variables::variable_value::VariableValue;
use modsecurity_collections::key_exclusions::same_name;
use modsecurity_collections::transaction::TxVariables;

/// The plan of a rule set: the steps of each phase, in order.
#[derive(Debug)]
pub(crate) struct Plan {
    phases: [Vec<Step>; NUMBER_OF_PHASES],
}

/// An entry of a phase.
#[derive(Debug, Clone)]
pub(crate) enum Step {
    /// A `SecMarker`, by its name.
    Marker { name: String },
    /// A rule that runs, with the plan of each rule of its chain (itself
    /// first).
    Rule { rule: Arc<Rule>, chain: Arc<[Link]> },
    /// A rule that a directive removed. It keeps its place: `skip` counts
    /// it.
    Removed { rule: Arc<Rule>, by: RemovedBy },
}
/// The directive that removed a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemovedBy {
    Id,
    Msg,
    Tag,
}

impl RemovedBy {
    /// The directive, as the debug log names it.
    pub(crate) fn directive(self) -> &'static str {
        match self {
            RemovedBy::Id => "an SecRuleRemove",
            RemovedBy::Msg => "a SecRuleRemoveByMsg",
            RemovedBy::Tag => "a SecRuleRemoveByTag",
        }
    }
}

/// What one rule of a chain does in its rule set.
#[derive(Debug, Default)]
pub struct Link {
    /// The transformations applied to each value, in order: the ones of
    /// `SecDefaultAction` (unless the rule has a `t:none`), the rule's
    /// own after its last `t:none`, then the ones of
    /// `SecRuleUpdateActionById` (likewise).
    pub(crate) transformations: Vec<Transformation>,
    /// Their names, joined with `,`.
    pub(crate) transformation_path: String,
    /// The rule's own targets that no `SecRuleUpdateTarget...` excludes:
    /// positions in the variables of the `SecRule`.
    pub(crate) targets: Vec<usize>,
    /// The targets that `SecRuleUpdateTarget...` directives add.
    pub(crate) added_targets: Vec<Arc<Variable>>,
    /// The `!TARGET`s of `SecRuleUpdateTarget...` directives.
    excluded_targets: Vec<Arc<Variable>>,
    /// The actions of the phase's `SecDefaultAction` that run when the
    /// rule matches: all but the disruptive one and the `setvar`s.
    pub(crate) default_actions: Vec<Arc<RuleAction>>,
    /// The `setvar`s of the phase's `SecDefaultAction`: they run on every
    /// match of the rule, before the rule's own.
    pub(crate) default_set_vars: Vec<Arc<RuleAction>>,
    /// What `block` does: the disruptive action of the phase's
    /// `SecDefaultAction`.
    pub(crate) block_actions: Vec<Arc<RuleAction>>,
    /// The actions that `SecRuleUpdateActionById` adds to the rule, but
    /// the `setvar`s.
    pub(crate) update_actions: Vec<Arc<RuleAction>>,
    /// The `setvar`s that `SecRuleUpdateActionById` adds: they run on every
    /// match of the rule, after the rule's own.
    pub(crate) update_set_vars: Vec<Arc<RuleAction>>,
    /// Whether an action of the rule, with what the rule set adds, names
    /// the record of a collection ([`Link::selections`]).
    selects_a_record: bool,
    /// Which of the rule's own actions `update_actions` replace.
    replaced: Replaced,
    /// Whether the actions of the chain (the ones its first rule runs)
    /// have a `sanitizeMatchedBytes`: its rules keep what their operators
    /// match.
    pub(crate) keeps_matched_bytes: bool,
    /// Whether the rule cannot match a plain value (ASCII letters and
    /// digits only): its operator does not match one, and its
    /// transformations give a plain value for a plain value. Such values
    /// are not transformed or given to the operator.
    pub(crate) skips_plain: bool,
    /// What removes the scores the rule sets.
    pub(crate) score: Score,
    /// The `TX` variable that decides whether the rule matches, when one
    /// does.
    pub(crate) tx_test: Option<TxTest>,
    /// Whether no message of the rule is ever reported: it is a rule of
    /// no chain, without `multiMatch`, and the logging actions that run
    /// when it matches leave the server log and the audit log off
    /// ([`reports`]). What only describes the match in the message is
    /// then left out: the tags, what matched and where.
    pub(crate) unreported: bool,
}

/// A rule that tests one `TX` variable: `SecRule TX:key "@lt 2"` or
/// `SecRule &TX:key "@eq 0"`, as the paranoia checks and the defaults of
/// OWASP CRS. The variable is the only thing the rule reads, as it is
/// stored (no transformation), and the operator gives its result alone
/// (`RuleOperator::evaluate_alone`). So the variable says whether the rule
/// matches, and one that does not match is not evaluated
/// (`RuleRun::sec_rule`): it would do nothing.
#[derive(Debug)]
pub(crate) struct TxTest {
    /// The key, in lower case: a lookup does not have to lower it.
    key: Vec<u8>,
    /// `&TX:key`: the rule tests how many values the key has, 0 or 1.
    counted: bool,
}

impl TxTest {
    /// The test `variable` is, when it is `TX:key` or `&TX:key`.
    fn of(variable: &Variable) -> Option<TxTest> {
        if variable.has_key_exclusions() {
            return None;
        }
        let (key, counted) = match variable.tx_read()? {
            TxRead::Value(key) => (key, false),
            TxRead::Count(key) => (key, true),
        };
        Some(TxTest { key: key.to_ascii_lowercase().into_bytes(), counted })
    }

    /// Whether the rule `sec_rule` of this test matches with the
    /// variables `tx`. (What a transaction removed from the rule's targets
    /// is not looked at: a rule said to match is evaluated.)
    pub(crate) fn matches(&self, sec_rule: &SecRule, tx: &TxVariables) -> bool {
        let input: &[u8] = match (self.counted, tx.get(&self.key)) {
            (true, Some(_)) => b"1",
            (true, None) => b"0",
            (false, Some(value)) => value,
            // Without a value the operator is not asked.
            (false, None) => return false,
        };
        sec_rule.operator.evaluate_alone(input).unwrap_or(true)
    }
}

/// Whether a rule whose logging actions are those of `actions` (`log`,
/// `nolog`, `auditlog`, `noauditlog`), in the order they run, reports its
/// message: to the server log or to the audit log, as
/// `RuleMessage::server_logged` and `audit_logged` say after them.
fn reports<'a>(actions: impl Iterator<Item = &'a RuleAction>) -> bool {
    let (mut server_log, mut audit_log) = (None, true);
    for a in actions {
        if let RuleAction::Logging(a) = a {
            server_log = a.server_log().or(server_log);
            audit_log = a.audit_log();
        }
    }
    server_log.unwrap_or(audit_log) || audit_log
}

/// The scores of a rule (the `setvar`s that set one, see
/// `SetVar::sets_a_score`) and what removes them: `SecRemoveScoreById`,
/// `SecRemoveScoreByTag` and `ctl:removeScoreById` name the chain by its
/// first rule, whose id and tags are the chain's.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Score {
    /// Whether the rule has a `setvar` that sets a score (its own, or one
    /// of `SecDefaultAction` or `SecRuleUpdateActionById`).
    pub(crate) set: bool,
    /// The id of the first rule of the chain.
    pub(crate) id: Option<Id>,
    /// Whether a `SecRemoveScoreById` or `SecRemoveScoreByTag` removes the
    /// chain's scores.
    pub(crate) removed: bool,
}

/// The actions of a rule that `SecRuleUpdateActionById` replaces: a rule
/// has one of each, and the one of the directive is it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Replaced {
    severity: bool,
    log_data: bool,
    msg: bool,
    /// The disruptive action or `block`: one of them in the directive
    /// replaces either.
    disruptive: bool,
}

impl Replaced {
    /// What the actions `updates` of `SecRuleUpdateActionById` replace.
    fn by(updates: &[Arc<RuleAction>]) -> Replaced {
        let has = |at: Stage| updates.iter().any(|a| stage(a) == at);
        Replaced {
            severity: has(Stage::Severity),
            log_data: has(Stage::LogData),
            msg: has(Stage::Msg),
            disruptive: has(Stage::Disruptive) || updates.iter().any(|a| matches!(**a, RuleAction::Block(_))),
        }
    }

    /// Whether the rule's own action `a` is replaced.
    fn replaces(self, a: &RuleAction) -> bool {
        match stage(a) {
            Stage::Tag => false,
            Stage::Severity => self.severity,
            Stage::LogData => self.log_data,
            Stage::Msg => self.msg,
            Stage::Other => self.disruptive && matches!(a, RuleAction::Block(_)),
            Stage::Disruptive => self.disruptive,
        }
    }
}

impl Plan {
    pub(crate) fn compile(rules: &RulesBuilder) -> Plan {
        let phases = Phase::ALL
            .map(|phase| rules.by_phase.for_phase(phase).iter().map(|entry| Step::compile(entry, rules)).collect());
        Plan { phases }
    }

    /// The steps of `phase`.
    pub(crate) fn for_phase(&self, phase: Phase) -> &[Step] {
        &self.phases[phase.index()]
    }
}

impl Step {
    fn compile(entry: &Entry, rules: &RulesBuilder) -> Step {
        let rule = match entry {
            Entry::Marker(marker) => return Step::Marker { name: marker.name.clone() },
            Entry::Rule(rule) => rule,
        };
        let ex = &rules.properties.exceptions;
        let by = if ex.removes_id(rule.id()) {
            Some(RemovedBy::Id)
        } else if ex.removed_msgs().iter().any(|msg| rule.msg_is(msg)) {
            Some(RemovedBy::Msg)
        } else if ex.removed_tags().iter().any(|tag| rule.has_tag_as_written(tag)) {
            Some(RemovedBy::Tag)
        } else {
            None
        };
        if let Some(by) = by {
            return Step::Removed { rule: rule.clone(), by };
        }
        let of_chain = OfChain::compile(rule, rules);
        let chain = rule.chain().map(|r| Link::compile(r, &of_chain, rules)).collect();
        Step::Rule { rule: rule.clone(), chain }
    }
}

/// The `setvar`s of a rule, in the order they run ([`Link::set_vars`]).
fn set_vars<'a>(
    defaults: &'a [Arc<RuleAction>],
    rule: &'a Rule,
    updates: &'a [Arc<RuleAction>],
) -> impl Iterator<Item = &'a SetVar> + use<'a> {
    let of = |actions: &'a [Arc<RuleAction>]| {
        actions.iter().filter_map(|a| match &**a {
            RuleAction::SetVar(set_var) => Some(set_var),
            _ => None,
        })
    };
    of(defaults).chain(rule.actions().set_vars()).chain(of(updates))
}

/// What the first rule of a chain says for all of its rules.
struct OfChain {
    /// [`Link::keeps_matched_bytes`].
    keeps_matched_bytes: bool,
    /// The id of the rule.
    id: Option<Id>,
    /// Whether a directive removes the scores the chain sets.
    score_removed: bool,
}

impl OfChain {
    fn compile(first: &Rule, rules: &RulesBuilder) -> OfChain {
        let (defaults, ex) = (&rules.properties.default_actions[first.phase().index()], &rules.properties.exceptions);
        let added = defaults.actions.iter().chain(ex.added_actions(first.id())).map(|a| &**a);
        OfChain {
            keeps_matched_bytes: (first.actions().after_tags().iter().chain(added))
                .any(|a| matches!(a, RuleAction::Sanitize(s) if s.keeps_matched_bytes())),
            id: first.id(),
            score_removed: ex.removes_score_of(first),
        }
    }
}

impl Link {
    fn compile(rule: &Rule, of_chain: &OfChain, rules: &RulesBuilder) -> Link {
        let transformations = Self::transformations(rule, rules);
        let skips_plain = matches!(rule.kind(), RuleKind::SecRule(r)
            if !r.operator.is_negated() && r.operator.op.never_matches_plain())
            && transformations.iter().all(Transformation::keeps_plain);
        let transformation_path = transformations.iter().map(Transformation::name).collect::<Vec<_>>().join(",");

        // SecRuleUpdateTargetByTag, ...ByMsg and ...ById, in this order:
        // a `!TARGET` excludes, anything else is added.
        let ex = &rules.properties.exceptions;
        let by_tag = ex.target_updates_by_tag().iter().filter(|(tag, _)| rule.has_tag_as_written(tag)).map(|(_, v)| v);
        let by_msg = ex.target_updates_by_msg().iter().filter(|(msg, _)| rule.msg_is(msg)).map(|(_, v)| v);
        let by_id = ex.target_updates_by_id(rule.id()).iter();
        let (mut added_targets, mut excluded_targets) = (Vec::new(), Vec::new());
        for update in by_tag.chain(by_msg).chain(by_id) {
            match update {
                TargetUpdate::Add(target) => added_targets.push(Arc::clone(target)),
                TargetUpdate::Exclude(target) => excluded_targets.push(Arc::clone(target)),
            }
        }

        let own = rule.as_sec_rule().map_or(&[][..], |r| &r.variables);
        let excluded = |v: &Variable| excluded_targets.iter().any(|e: &Arc<Variable>| v.same_as(e));
        let targets = (0..own.len()).filter(|&i| !excluded(&own[i])).collect();

        let defaults = &rules.properties.default_actions[rule.phase().index()];
        let (block_actions, default_actions): (Vec<_>, Vec<_>) =
            defaults.actions.iter().cloned().partition(|a| a.is_disruptive());
        // A `setvar` runs on every match, as the rule's own do.
        let is_set_var = |a: &Arc<RuleAction>| matches!(**a, RuleAction::SetVar(_));
        let (default_set_vars, default_actions): (Vec<_>, Vec<_>) = default_actions.into_iter().partition(is_set_var);
        let (update_set_vars, update_actions): (Vec<_>, Vec<_>) =
            ex.added_actions(rule.id()).iter().cloned().partition(is_set_var);
        let replaced = Replaced::by(&update_actions);

        let added = || default_actions.iter().chain(&update_actions).map(|a| &**a);
        let selects_a_record = added().chain(rule.actions().after_tags()).any(RuleAction::selects_a_record);
        let sets_a_score = set_vars(&default_set_vars, rule, &update_set_vars).any(SetVar::sets_a_score);
        let alone = !rule.has_chain_action() && !rule.continues_chain() && !rule.has_multi_match();
        let unreported = alone && !reports(added().chain(rule.actions().after_tags()));

        // The one target is all the rule reads, and evaluating the rule
        // does nothing before its operator matches (a chain that keeps
        // what it matched first forgets what the chain before it kept).
        let tx_test = match rule.as_sec_rule() {
            Some(SecRule { variables, operator, .. })
                if added_targets.is_empty()
                    && transformations.is_empty()
                    && !of_chain.keeps_matched_bytes
                    && operator.evaluate_alone(b"").is_some() =>
            {
                match &variables[..] {
                    [variable] => TxTest::of(variable),
                    _ => None,
                }
            }
            _ => None,
        };

        Link {
            transformations,
            transformation_path,
            targets,
            added_targets,
            excluded_targets,
            default_actions,
            default_set_vars,
            block_actions,
            update_actions,
            update_set_vars,
            replaced,
            selects_a_record,
            keeps_matched_bytes: of_chain.keeps_matched_bytes,
            skips_plain,
            tx_test,
            unreported,
            score: Score { set: sets_a_score, id: of_chain.id, removed: of_chain.score_removed },
        }
    }

    /// The `setvar`s that run on every match of `rule` (the rule of this
    /// plan), in the order they run: the ones of `SecDefaultAction`, the
    /// rule's own, then the ones of `SecRuleUpdateActionById`.
    pub(crate) fn set_vars<'a>(&'a self, rule: &'a Rule) -> impl Iterator<Item = &'a SetVar> + use<'a> {
        set_vars(&self.default_set_vars, rule, &self.update_set_vars)
    }

    /// What the rule set adds to the actions of the rule that are not
    /// `setvar`s: the ones of `SecDefaultAction`, then the ones of
    /// `SecRuleUpdateActionById`.
    pub(crate) fn added_actions(&self) -> impl Iterator<Item = &RuleAction> {
        self.default_actions.iter().chain(&self.update_actions).map(|a| &**a)
    }

    /// The actions that name the record of a collection (`initcol`,
    /// `setsid`, `setuid`, `setrsc`), in the order they run: on every
    /// match of `rule` (the rule of this plan), before its `setvar`s. So
    /// `initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1` counts in the record
    /// it names, as in ModSecurity v2. (They used to run with the other
    /// actions, once the chain matched: the `setvar` wrote to the record
    /// selected before the rule, the one without a name in the first rule
    /// to select one.)
    pub(crate) fn selections<'a>(&'a self, rule: &'a Rule) -> impl Iterator<Item = &'a RuleAction> + use<'a> {
        let all = self.added_actions().chain(rule.actions().after_tags());
        all.filter(|a| self.selects_a_record && a.selects_a_record())
    }

    /// The actions of `rule` (the rule of this plan) that run once its
    /// chain matched, after its tags: its own, but the ones an action of
    /// `SecRuleUpdateActionById` replaces (`severity`, `logdata`, `msg`,
    /// and the disruptive action or `block`). The ones of
    /// [`Link::selections`] are among them, and are not run again.
    pub(crate) fn own_actions<'a>(&self, rule: &'a Rule) -> impl Iterator<Item = &'a RuleAction> + use<'a> {
        let replaced = self.replaced;
        rule.actions().after_tags().iter().filter(move |a| !replaced.replaces(a))
    }

    fn transformations(rule: &Rule, rules: &RulesBuilder) -> Vec<Transformation> {
        let mut list = Vec::new();
        let own = rule.transformations();

        // The ones of SecDefaultAction, unless the rule has a `t:none`.
        if !own.iter().any(Transformation::is_none) {
            let defaults = &rules.properties.default_actions[rule.phase().index()];
            list.extend(defaults.transformations.iter().cloned());
        }

        // The rule's own, then the ones of SecRuleUpdateActionById: of
        // each list, what follows its last `t:none`.
        fn after_last_none(all: &[Transformation]) -> &[Transformation] {
            &all[all.iter().rposition(Transformation::is_none).map_or(0, |i| i + 1)..]
        }
        list.extend_from_slice(after_last_none(own));
        list.extend_from_slice(after_last_none(rules.properties.exceptions.added_transformations(rule.id())));
        list
    }

    /// Whether a `!TARGET` of a `SecRuleUpdateTarget...` directive
    /// excludes the value `v`: for `COLLECTION:/regex/`, a value of that
    /// collection whose key the regex matches (`!ARGS:/regex/` excludes no
    /// value of `ARGS_NAMES`; that is `!ARGS_NAMES:/regex/`); otherwise by
    /// full name. Names ignore case ([`same_name`]).
    pub(crate) fn excludes_value(&self, v: &VariableValue) -> bool {
        self.excluded_targets.iter().any(|e| match e.regex() {
            Some(r) => same_name(v.collection(), e.collection_name().as_bytes()) && r.is_match(v.key()),
            None => same_name(v.key_with_collection(), e.full_name().as_bytes()),
        })
    }
}

#[cfg(test)]
mod plain_tests;
#[cfg(test)]
mod scenarios;
#[cfg(test)]
mod shortcut_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules_set::Rules;
    use crate::test_support::status_of;

    fn rules(conf: &str) -> Rules {
        let mut rules = RulesBuilder::new();
        rules.load(conf).unwrap();
        rules.build()
    }

    /// The plan of the rules of phase 1: `removed` or the transformation
    /// path and the targets of each rule of the chain.
    fn phase1(rules: &Rules) -> Vec<String> {
        let describe = |rule: &Rule, link: &Link| {
            let own = rule.as_sec_rule().map_or(&[][..], |r| &r.variables);
            let targets = link.targets.iter().map(|&i| own[i].full_name());
            let added = link.added_targets.iter().map(|v| v.full_name());
            format!("[{}] {}", link.transformation_path, targets.chain(added).collect::<Vec<_>>().join("|"))
        };
        rules
            .plan()
            .for_phase(Phase::RequestHeaders)
            .iter()
            .map(|step| match step {
                Step::Marker { .. } => "marker".to_string(),
                Step::Removed { by, .. } => format!("removed by {}", by.directive()),
                Step::Rule { rule, chain } => {
                    rule.chain().zip(chain.iter()).map(|(r, l)| describe(r, l)).collect::<Vec<_>>().join(" -> ")
                }
            })
            .collect()
    }

    #[test]
    fn transformations() {
        let plan = phase1(&rules(
            r#"
            SecDefaultAction "phase:1,pass,t:lowercase"
            SecRule ARGS "@rx x" "id:1,phase:1,pass,t:trim"
            SecRule ARGS "@rx x" "id:2,phase:1,pass,t:trim,t:none,t:urlDecode,t:length"
            SecRule ARGS "@rx x" "id:3,phase:1,pass,t:trim,chain"
                SecRule ARGS "@rx x" "t:none,t:hexEncode"
            SecRuleUpdateActionById 1 "t:none,t:sha1"
            "#,
        ));
        assert_eq!(
            plan,
            [
                // The default, the rule's own, then the update's after its t:none.
                "[t:lowercase,t:trim,t:sha1] ARGS",
                // A t:none drops the default and what precedes it.
                "[t:urlDecode,t:length] ARGS",
                "[t:lowercase,t:trim] ARGS -> [t:hexEncode] ARGS",
            ]
        );
    }

    #[test]
    fn targets() {
        let plan = phase1(&rules(
            r#"
            SecRule ARGS|REQUEST_COOKIES|ARGS_NAMES "@rx x" "id:1,phase:1,pass,tag:'a',msg:'m'"
            SecRule ARGS|REQUEST_COOKIES "@rx x" "id:2,phase:1,pass,tag:'b'"
            SecRuleUpdateTargetById 1 "!REQUEST_COOKIES"
            SecRuleUpdateTargetById 1 "!ARGS:skipped"
            SecRuleUpdateTargetByTag a "REQUEST_URI"
            SecRuleUpdateTargetByMsg m "!ARGS_NAMES"
            SecRuleUpdateTargetByTag b "XML:/*"
            "#,
        ));
        // `!ARGS:skipped` leaves ARGS in the list: it excludes a value.
        assert_eq!(plan, ["[] ARGS|REQUEST_URI", "[] ARGS|REQUEST_COOKIES|XML:/*"]);
    }

    #[test]
    fn removed_rules_keep_their_place() {
        let conf = r#"
            SecRule ARGS "@rx x" "id:1,phase:1,pass,tag:'t'"
            SecMarker HERE
            SecRule ARGS "@rx x" "id:2,phase:1,pass,msg:'m'"
            SecRule ARGS "@rx x" "id:3,phase:1,pass"
            SecAction "id:4,phase:1,pass"
            SecRuleRemoveByTag t
            SecRuleRemoveByMsg m
            SecRuleRemoveById 3
        "#;
        assert_eq!(
            phase1(&rules(conf)),
            [
                "removed by a SecRuleRemoveByTag",
                "marker",
                "removed by a SecRuleRemoveByMsg",
                "removed by an SecRuleRemove",
                "[] ",
            ]
        );
    }

    /// The directives are matched with tags and messages as written: a
    /// macro in them expands to nothing. (They used to be expanded for
    /// each transaction, as in C++.)
    #[test]
    fn tags_and_messages_are_matched_as_written() {
        let conf = r#"
            SecAction "id:1,phase:1,pass,setvar:tx.kind=attack"
            SecRule ARGS "@rx x" "id:2,phase:1,pass,tag:'%{tx.kind}-sqli'"
            SecRule ARGS "@rx x" "id:3,phase:1,pass,tag:'%{tx.kind}-xss'"
            SecRuleRemoveByTag attack-sqli
            SecRuleRemoveByTag -xss
        "#;
        assert_eq!(phase1(&rules(conf)), ["[] ", "[] ARGS", "removed by a SecRuleRemoveByTag"]);
    }

    #[test]
    fn actions_of_the_rule_set() {
        let rules = rules(
            r#"
            SecDefaultAction "phase:1,log,auditlog,deny,status:403,t:lowercase,setvar:tx.a=+1"
            SecRule ARGS "@rx x" "id:1,phase:1,block"
            SecRule ARGS "@rx x" "id:2,phase:2,block"
            SecRuleUpdateActionById 1 "pass,tag:'updated',t:trim,setvar:tx.b=+1"
            "#,
        );
        let names = |list: &[Arc<RuleAction>]| list.iter().map(|a| a.name().to_string()).collect::<Vec<_>>();
        let link = |phase| match &rules.plan().for_phase(phase)[0] {
            Step::Rule { chain, .. } => &chain[0],
            _ => panic!("a rule"),
        };
        let one = link(Phase::RequestHeaders);
        assert_eq!(names(&one.default_actions), ["log", "auditlog", "status"]);
        assert_eq!(names(&one.block_actions), ["deny"]);
        // The transformation is with the transformations.
        assert_eq!(names(&one.update_actions), ["pass", "tag"]);
        // The setvars run on every match, apart.
        assert_eq!(names(&one.default_set_vars), ["setvar"]);
        assert_eq!(names(&one.update_set_vars), ["setvar"]);
        assert_eq!(one.transformation_path, "t:lowercase,t:trim");
        // Phase 2 has no SecDefaultAction.
        let two = link(Phase::RequestBody);
        assert!(two.default_actions.is_empty() && two.block_actions.is_empty() && two.update_actions.is_empty());
        assert!(two.default_set_vars.is_empty() && two.update_set_vars.is_empty());
    }

    /// `SecRuleUpdateActionById` replaces the rule's disruptive action
    /// only with another one. (In C++ any action it adds, a `tag` for
    /// instance, switches the rule's disruptive action off.)
    #[test]
    fn an_update_replaces_the_disruptive_action_only_with_another() {
        let status = |update: &str| {
            let rule = "SecRule REQUEST_URI \"@contains x\" \"id:1,phase:1,deny,status:403\"";
            status_of(&format!("{rule}\n{update}"), "/x")
        };
        assert_eq!(status(""), Some(403));
        assert_eq!(status("SecRuleUpdateActionById 1 \"tag:'extra'\""), Some(403));
        assert_eq!(status("SecRuleUpdateActionById 1 \"setvar:tx.seen=1,logdata:'x'\""), Some(403));
        assert_eq!(status("SecRuleUpdateActionById 1 \"pass\""), None);
    }

    /// A `msg`, `logdata` or `severity` of `SecRuleUpdateActionById` takes
    /// the place of the rule's own; what the update does not name stays.
    #[test]
    fn an_update_replaces_msg_logdata_and_severity() {
        // The message, data and severity of each message of the rule.
        let seen = |rule_actions: &str, update: &str| {
            let rules = rules(&format!(
                "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,log,{rule_actions}\"\nSecRuleUpdateActionById 1 \"{update}\""
            ));
            let ms = crate::ModSecurity::new();
            let mut t = crate::Transaction::new(&ms, &rules, None);
            t.process_uri(b"/?a=x&b=xx", b"GET", b"1.1");
            t.process_request_headers();
            let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
            let messages = t.rule_messages().iter().map(|m| (text(m.message()), text(m.data()), m.severity()));
            (messages.collect::<Vec<_>>(), t.outcome.highest_severity_value())
        };
        let message = |msg: &str, data: &str, severity| (msg.to_string(), data.to_string(), Some(severity));
        let own = "msg:'own',logdata:'own data',severity:2";

        assert_eq!(seen(own, "tag:'t'"), (vec![message("own", "own data", 2)], 2));
        assert_eq!(
            seen(own, "msg:'new %{MATCHED_VAR}',logdata:'new data',severity:5"),
            (vec![message("new xx", "new data", 5)], 5)
        );
        // Each on its own.
        assert_eq!(seen(own, "msg:'new'"), (vec![message("new", "own data", 2)], 2));
        assert_eq!(seen(own, "logdata:'new data'"), (vec![message("own", "new data", 2)], 2));
        assert_eq!(seen(own, "severity:'WARNING'"), (vec![message("own", "own data", 4)], 4));
        // A rule that has none gets the update's.
        assert_eq!(seen("t:none", "msg:'new',severity:5"), (vec![message("new", "", 5)], 5));
        // With multiMatch, every message of the rule.
        let both = vec![message("new", "own data", 5), message("new", "own data", 5)];
        assert_eq!(seen(&format!("multiMatch,{own}"), "msg:'new',severity:5"), (both, 5));

        // The plan says which of the rule's own actions run.
        let rules = rules(&format!(
            "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,skip:1,{own}\"\n\
             SecRuleUpdateActionById 1 \"msg:'new',pass\""
        ));
        let Step::Rule { rule, chain } = &rules.plan().for_phase(Phase::RequestHeaders)[0] else { panic!("a rule") };
        let names: Vec<&str> = chain[0].own_actions(rule).map(|a| a.name()).collect();
        assert_eq!(names, ["severity", "logdata", "skip"]);
    }

    /// Every way of removing a target by its name compares names ignoring
    /// case. (`SecRuleUpdateTargetById` and `ctl:ruleRemoveTargetBy...`
    /// compared the value's name exactly: `?Password=x` escaped a removal
    /// of `ARGS:password`.)
    #[test]
    fn target_removals_ignore_case() {
        let status = |removal: &str, query: &str| {
            let rule = "SecRule ARGS{} \"@rx x\" \"id:1,phase:1,deny,status:403,tag:'t'\"";
            let conf = match removal.strip_prefix('|') {
                Some(excluded) => rule.replace("{}", &format!("|{excluded}")),
                None => format!("{removal}\n{}", rule.replace("{}", "")),
            };
            status_of(&conf, format!("/?{query}=x"))
        };
        for removal in [
            "|!ARGS:password",
            "SecRuleUpdateTargetById 1 \"!ARGS:password\"",
            "SecRuleUpdateTargetByTag t \"!args:PASSWORD\"",
            "SecAction \"id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetById=1;ARGS:password\"",
            "SecAction \"id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=t;args:password\"",
        ] {
            assert_eq!(status(removal, "Password"), None, "{removal}");
            assert_eq!(status(removal, "PASSWORD"), None, "{removal}");
            assert_eq!(status(removal, "other"), Some(403), "{removal}");
        }
    }

    #[test]
    fn a_new_load_makes_a_new_plan() {
        let rules = rules(r#"SecRule ARGS "@rx x" "id:1,phase:1,pass""#);
        assert_eq!(phase1(&rules), ["[] ARGS"]);
        let mut rules = rules.into_builder();
        rules.load("SecRuleRemoveById 1\nSecRule ARGS \"@rx x\" \"id:2,phase:1,pass,t:trim\"").unwrap();
        assert_eq!(phase1(&rules.build()), ["removed by an SecRuleRemove", "[t:trim] ARGS"]);
    }
}

#[cfg(test)]
mod exclusion_tests {
    use crate::instance::ModSecurity;
    use crate::rules_set::RulesBuilder;
    use crate::transaction::Transaction;

    /// The status of a request for `uri` with the cookie `cookie` under
    /// a rule that denies any argument or cookie, with `update` after it.
    fn status(update: &str, uri: &str, cookie: &str) -> Option<u16> {
        status_of("ARGS|REQUEST_COOKIES|REQUEST_HEADERS:X-Id", update, uri, cookie)
    }

    /// The same with the targets `targets`.
    fn status_of(targets: &str, update: &str, uri: &str, cookie: &str) -> Option<u16> {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine On\n\
                 SecRule {targets} \"@rx .\" \"id:1,phase:1,deny,status:403\"\n{update}"
            ))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(uri.as_bytes(), b"GET", b"1.1");
        if !cookie.is_empty() {
            t.add_request_header(b"Cookie", cookie.as_bytes());
        }
        t.process_request_headers();
        t.intervention().map(|i| i.status)
    }

    #[test]
    fn a_regex_exclusion_excludes_its_collection_only() {
        let update = "SecRuleUpdateTargetById 1 \"!ARGS:/^id$/\"";
        assert_eq!(status(update, "/?id=1", ""), None);
        assert_eq!(status(update, "/?ID=1", ""), None);
        // A cookie with the same name is still inspected.
        assert_eq!(status(update, "/", "id=1"), Some(403));
        let update = "SecRuleUpdateTargetById 1 \"!REQUEST_COOKIES:/^id$/\"";
        assert_eq!(status(update, "/", "id=1"), None);
        assert_eq!(status(update, "/?id=1", ""), Some(403));
        // The collection name is compared ignoring case, as a plain
        // exclusion's.
        assert_eq!(status("SecRuleUpdateTargetById 1 \"!args:/^id$/\"", "/?id=1", ""), None);
        assert_eq!(status("SecRuleUpdateTargetById 1 \"!ARGS:id\"", "/", "id=1"), Some(403));

        // The names of a collection are another collection:
        // `!ARGS:/regex/` does not exclude `ARGS_NAMES`.
        let names = "ARGS_NAMES|REQUEST_COOKIES_NAMES";
        let update = "SecRuleUpdateTargetById 1 \"!ARGS:/^id$/\"";
        assert_eq!(status_of(names, update, "/?id=1", ""), Some(403));
        assert_eq!(status_of("ARGS_GET", update, "/?id=1", ""), Some(403));
        let update = "SecRuleUpdateTargetById 1 \"!ARGS_NAMES:/^id$/\"";
        assert_eq!(status_of(names, update, "/?id=1", ""), None);
        assert_eq!(status_of(names, update, "/", "id=1"), Some(403));
        assert_eq!(status_of("ARGS", update, "/?id=1", ""), Some(403));
    }

    /// An exclusion that names a whole target of the rule removes it: a
    /// name whatever its case, a regular expression only as it is
    /// written. For a persistent collection there is no other way: the
    /// keys of its values have the key of the record in them.
    #[test]
    fn an_exclusion_of_a_whole_target() {
        let status = |target: &str, update: &str| {
            let conf = format!(
                "SecAction \"id:1,phase:1,pass,nolog,initcol:ip=%{{REMOTE_ADDR}},setvar:ip.foo=x\"\n\
                 SecRule {target} \"@rx x\" \"id:2,phase:1,deny,status:403\"\n\
                 SecRuleUpdateTargetById 2 \"{update}\""
            );
            crate::test_support::status_of(&conf, "/?a=x")
        };
        assert_eq!(status("IP:foo", "!IP:foo"), None);
        assert_eq!(status("IP:foo", "!IP:FOO"), None);
        assert_eq!(status("IP:foo", "!ip:Foo"), None);
        assert_eq!(status("IP:foo", "!IP:fo"), Some(403));
        assert_eq!(status("IP:foo", "!GLOBAL:foo"), Some(403));
        assert_eq!(status("ARGS:a", "!ARGS:A"), None);
        // `\D` is not `\d`.
        assert_eq!(status("ARGS:/^\\D/", "!ARGS:/^\\D/"), None);
        assert_eq!(status("ARGS:/^\\D/", "!ARGS:/^\\d/"), Some(403));
    }
}
