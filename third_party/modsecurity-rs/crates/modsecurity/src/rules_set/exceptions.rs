//! Rule exceptions configured by `SecRuleRemoveBy*`, `SecRuleUpdate*`
//! and `SecRemoveScoreBy*`.
//!
//! The entries of every table are kept in the order of the
//! configuration.

use std::collections::HashMap;
use std::ops::RangeInclusive;
use std::sync::Arc;

use crate::actions::rule_action::RuleAction;
use crate::actions::transformation::Transformation;
use crate::rule::Id;
use crate::variables::variable::{Targets, Variable};

/// What `SecRuleUpdate...ById` directives give to rules: per rule id, in
/// the order of the configuration.
#[derive(Debug)]
struct IdMultimap<V> {
    by_id: HashMap<Id, Vec<V>>,
}

impl<V> Default for IdMultimap<V> {
    fn default() -> Self {
        IdMultimap { by_id: HashMap::new() }
    }
}

impl<V: Clone> IdMultimap<V> {
    fn push(&mut self, id: Id, value: V) {
        self.by_id.entry(id).or_default().push(value);
    }

    /// The entries for the rule with id `rule_id`, in order (none for a
    /// rule without an id).
    fn for_rule(&self, rule_id: Option<Id>) -> &[V] {
        rule_id.and_then(|id| self.by_id.get(&id)).map_or(&[], Vec::as_slice)
    }

    /// Adds the entries of `from` (a configuration loaded later) after
    /// the ones already here.
    fn merge_from(&mut self, from: &IdMultimap<V>) {
        for (&key, values) in &from.by_id {
            self.by_id.entry(key).or_default().extend(values.iter().cloned());
        }
    }
}

/// What a `SecRuleUpdateTarget...` directive does to the targets of the
/// rules it names.
#[derive(Debug, Clone)]
pub enum TargetUpdate {
    /// `TARGET`.
    Add(Arc<Variable>),
    /// `!TARGET`.
    Exclude(Arc<Variable>),
}

impl TargetUpdate {
    fn of(targets: Targets) -> impl Iterator<Item = TargetUpdate> {
        let added = targets.inspected.into_iter().map(|v| TargetUpdate::Add(Arc::new(v)));
        added.chain(targets.excluded.into_iter().map(|v| TargetUpdate::Exclude(Arc::new(v))))
    }
}

#[derive(Debug, Default)]
pub struct RulesExceptions {
    /// `SecRuleUpdateTargetByTag` and `...ByMsg`: the tag or the message
    /// (one allocation for all the targets of a directive), and the update.
    target_updates_by_tag: Vec<(Arc<str>, TargetUpdate)>,
    target_updates_by_msg: Vec<(Arc<str>, TargetUpdate)>,
    target_updates_by_id: IdMultimap<TargetUpdate>,
    /// `SecRuleUpdateActionById`: the transformations it adds to a rule.
    added_transformations: IdMultimap<Transformation>,
    /// `SecRuleUpdateActionById`: the actions it adds to a rule, run on a
    /// match.
    added_actions: IdMultimap<Arc<RuleAction>>,
    removed_msgs: Vec<String>,
    removed_tags: Vec<String>,
    /// The ids of `SecRuleRemoveById`: ranges, of one id for a single one.
    removed_ids: Vec<RangeInclusive<Id>>,
    /// The ids of `SecRemoveScoreById` (as `removed_ids`).
    score_removed_ids: Vec<RangeInclusive<Id>>,
    /// The tags of `SecRemoveScoreByTag`.
    score_removed_tags: Vec<String>,
}

impl RulesExceptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// `SecRuleUpdateActionById`: adds the actions and transformations to
    /// the rule `id`.
    pub fn update_actions_by_id(&mut self, id: Id, actions: Vec<RuleAction>, transformations: Vec<Transformation>) {
        for a in actions {
            self.added_actions.push(id, Arc::new(a));
        }
        for t in transformations {
            self.added_transformations.push(id, t);
        }
    }

    /// `SecRuleRemoveByMsg`: removes the rules whose `msg` is `msg`.
    pub fn remove_by_msg(&mut self, msg: &str) {
        self.removed_msgs.push(msg.to_string());
    }

    /// `SecRuleRemoveByTag`: removes the rules with the `tag` `tag`.
    pub fn remove_by_tag(&mut self, tag: &str) {
        self.removed_tags.push(tag.to_string());
    }

    /// `SecRuleUpdateTargetByMsg`: changes the targets of the rules whose
    /// `msg` is `msg`.
    pub fn update_targets_by_msg(&mut self, msg: &str, targets: Targets) {
        let msg: Arc<str> = Arc::from(msg);
        self.target_updates_by_msg.extend(TargetUpdate::of(targets).map(|update| (Arc::clone(&msg), update)));
    }

    /// `SecRuleUpdateTargetByTag`: changes the targets of the rules with
    /// the `tag` `tag`.
    pub fn update_targets_by_tag(&mut self, tag: &str, targets: Targets) {
        let tag: Arc<str> = Arc::from(tag);
        self.target_updates_by_tag.extend(TargetUpdate::of(targets).map(|update| (Arc::clone(&tag), update)));
    }

    /// `SecRuleUpdateTargetById`: changes the targets of the rule `id`.
    pub fn update_targets_by_id(&mut self, id: Id, targets: Targets) {
        for update in TargetUpdate::of(targets) {
            self.target_updates_by_id.push(id, update);
        }
    }

    /// `SecRuleRemoveById`: removes the rules with the ids and in the
    /// ranges of ids (`first-last`) of `list`, separated by spaces.
    pub fn remove_by_id(&mut self, list: &str) -> Result<(), String> {
        self.removed_ids.extend(crate::rule::id::parse_list(list)?);
        Ok(())
    }

    /// Whether `SecRuleRemoveById` removes the rule `id` (never a rule
    /// without an id).
    pub fn removes_id(&self, id: impl Into<Option<Id>>) -> bool {
        id.into().is_some_and(|id| self.removed_ids.iter().any(|range| range.contains(&id)))
    }

    /// `SecRemoveScoreById`: the rules with the ids and in the ranges of
    /// `list` (as `SecRuleRemoveById` reads it) match and log, but do not
    /// set scores (see `SetVar::sets_a_score`).
    pub fn remove_score_by_id(&mut self, list: &str) -> Result<(), String> {
        self.score_removed_ids.extend(crate::rule::id::parse_list(list)?);
        Ok(())
    }

    /// `SecRemoveScoreByTag`: the rules with the `tag` `tag` (as written,
    /// as `SecRuleRemoveByTag` compares them) do not set scores.
    pub fn remove_score_by_tag(&mut self, tag: &str) {
        self.score_removed_tags.push(tag.to_string());
    }

    /// Whether `SecRemoveScoreById` or `SecRemoveScoreByTag` removes the
    /// scores of the chain whose first rule is `rule`.
    pub fn removes_score_of(&self, rule: &crate::rule::Rule) -> bool {
        rule.id().is_some_and(|id| self.score_removed_ids.iter().any(|range| range.contains(&id)))
            || self.score_removed_tags.iter().any(|tag| rule.has_tag_as_written(tag))
    }

    /// The messages of `SecRuleRemoveByMsg`.
    pub fn removed_msgs(&self) -> &[String] {
        &self.removed_msgs
    }

    /// The tags of `SecRuleRemoveByTag`.
    pub fn removed_tags(&self) -> &[String] {
        &self.removed_tags
    }

    /// The targets of `SecRuleUpdateTargetByTag`, each with its tag.
    pub fn target_updates_by_tag(&self) -> &[(Arc<str>, TargetUpdate)] {
        &self.target_updates_by_tag
    }

    /// The targets of `SecRuleUpdateTargetByMsg`, each with its message.
    pub fn target_updates_by_msg(&self) -> &[(Arc<str>, TargetUpdate)] {
        &self.target_updates_by_msg
    }

    /// The targets `SecRuleUpdateTargetById` gives the rule `id` (none
    /// for a rule without an id).
    pub fn target_updates_by_id(&self, id: Option<Id>) -> &[TargetUpdate] {
        self.target_updates_by_id.for_rule(id)
    }

    /// The actions `SecRuleUpdateActionById` adds to the rule `id`.
    pub fn added_actions(&self, id: Option<Id>) -> &[Arc<RuleAction>] {
        self.added_actions.for_rule(id)
    }

    /// The transformations `SecRuleUpdateActionById` adds to the rule
    /// `id`.
    pub fn added_transformations(&self, id: Option<Id>) -> &[Transformation] {
        self.added_transformations.for_rule(id)
    }

    /// Adds the exceptions of `from` (of a merged rule set) to these.
    pub fn merge(&mut self, from: &RulesExceptions) {
        self.removed_ids.extend(from.removed_ids.iter().cloned());
        self.target_updates_by_tag.extend(from.target_updates_by_tag.iter().cloned());
        self.target_updates_by_msg.extend(from.target_updates_by_msg.iter().cloned());
        self.target_updates_by_id.merge_from(&from.target_updates_by_id);
        self.added_actions.merge_from(&from.added_actions);
        self.added_transformations.merge_from(&from.added_transformations);
        self.removed_msgs.extend(from.removed_msgs.iter().cloned());
        self.removed_tags.extend(from.removed_tags.iter().cloned());
        self.score_removed_ids.extend(from.score_removed_ids.iter().cloned());
        self.score_removed_tags.extend(from.score_removed_tags.iter().cloned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_multimap_keeps_the_order() {
        let mut m = IdMultimap::default();
        m.push(1, "a");
        m.push(2, "x");
        m.push(1, "b");
        assert_eq!(m.for_rule(Some(1)), ["a", "b"]);
        assert_eq!(m.for_rule(Some(2)), ["x"]);
        assert!(m.for_rule(Some(3)).is_empty());
        let mut n = IdMultimap::default();
        n.push(1, "c");
        n.merge_from(&m);
        assert_eq!(n.for_rule(Some(1)), ["c", "a", "b"]);
    }

    /// The actions and targets that `SecRuleUpdate...ById` directives
    /// give a rule are in the order of the configuration, however many
    /// times it was loaded in pieces. (They were in the order of a C++
    /// hash table: reversed by every other merge of rule sets.)
    #[test]
    fn updates_are_in_the_order_of_the_configuration() {
        let rule = "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass\"\n";
        let updates = "SecRuleUpdateActionById 1 \"tag:'first'\"\nSecRuleUpdateActionById 1 \"tag:'second',tag:'third'\"\n\
                       SecRuleUpdateTargetById 1 \"REQUEST_URI\"\nSecRuleUpdateTargetById 1 \"REQUEST_METHOD\"\n";
        let describe = |rules: &crate::Rules| {
            let ex = &rules.properties.exceptions;
            let tags: Vec<String> = ex
                .added_actions(Some(1))
                .iter()
                .filter_map(|a| match &**a {
                    RuleAction::Tag(tag) => Some(String::from_utf8_lossy(&tag.string.text()).into_owned()),
                    _ => None,
                })
                .collect();
            let targets: Vec<&str> = ex
                .target_updates_by_id(Some(1))
                .iter()
                .map(|update| match update {
                    TargetUpdate::Add(target) => target.full_name(),
                    TargetUpdate::Exclude(target) => panic!("!{}", target.full_name()),
                })
                .collect();
            (tags.join(","), targets.join("|"))
        };
        // In one load, in two, and merged into another rule set twice
        // over (as a connector does for nested locations).
        let mut one = crate::RulesBuilder::new();
        one.load(&format!("{rule}{updates}")).unwrap();
        let mut two = crate::RulesBuilder::new();
        two.load(rule).unwrap();
        two.load(updates).unwrap();
        let mut outer = crate::RulesBuilder::new();
        let two = two.build();
        outer.merge(&two).unwrap();
        let mut inner = crate::RulesBuilder::new();
        let outer = outer.build();
        inner.merge(&outer).unwrap();
        let (one, inner) = (one.build(), inner.build());
        for rules in [&one, &two, &outer, &inner] {
            assert_eq!(describe(rules), ("first,second,third".to_string(), "REQUEST_URI|REQUEST_METHOD".to_string()));
        }
    }

    /// `SecRuleRemoveById` takes ids as rules have them, and compares
    /// the bounds of a range as numbers. (C++ compared the bounds as
    /// text, so `5-10` was refused and `10-5` accepted; read each id as
    /// far as its digits go; and kept ids as 32 bit integers, so that
    /// removing rule 1 also removed rule 4294967297.)
    #[test]
    fn remove_by_id_reads_ids_and_ranges() {
        let id = |n: Id| n;
        let mut e = RulesExceptions::new();
        assert!(e.remove_by_id("1 5-9").is_ok());
        assert!(e.removes_id(id(1)) && e.removes_id(id(5)) && e.removes_id(id(9)));
        assert!(!e.removes_id(id(2)) && !e.removes_id(id(10)) && !e.removes_id(id(4294967297)));
        assert!(e.remove_by_id("5-10 4294967297 \"20\"").is_ok());
        assert!(e.removes_id(id(10)) && e.removes_id(id(4294967297)) && e.removes_id(id(20)));
        for (list, error) in [
            ("10-5", "Invalid range: 10-5"),
            ("x", "Not a number or range: x"),
            ("12abc", "Not a number or range: 12abc"),
            ("1-x", "Not a number: x"),
            ("-5", "Not a number: "),
            ("", "Not a number or range: "),
            ("  ", "Not a number or range:   "),
        ] {
            assert_eq!(e.remove_by_id(list).unwrap_err(), error, "{list:?}");
        }
        // A list with an error adds nothing.
        assert!(e.remove_by_id("30 x").is_err() && !e.removes_id(id(30)));
    }

    /// `SecRuleUpdateActionById` cannot give a rule another id, phase or
    /// chain. (C++ prints "General failure" on standard output and goes
    /// on without the action.)
    #[test]
    fn update_action_by_id_refuses_what_makes_the_rule() {
        let load = |actions: &str| {
            let mut rules = crate::RulesBuilder::new();
            rules.load(&format!(
                "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass\"\nSecRuleUpdateActionById 1 \"{actions}\"\n"
            ))
        };
        assert!(load("deny,status:403,tag:'x',t:lowercase").is_ok());
        for actions in ["id:2", "pass,phase:2", "chain", "rev:'2'", "ver:'x'", "maturity:1", "accuracy:1"] {
            let error = load(actions).unwrap_err().to_string();
            assert!(error.contains("SecRuleUpdateActionById: the action `"), "{actions}: {error}");
        }
    }
}
