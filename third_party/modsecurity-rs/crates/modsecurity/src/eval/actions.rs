//! Running the actions of a rule (see [`Actions`](crate::rule::Actions)
//! for when each runs).

use super::rule::RuleRun;
use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::actions::rule_action::RuleAction;
use crate::rule::{Stage, stage};
use crate::rules_set::properties::RuleEngine;
use crate::transaction::Transaction;

/// Whether the disruptive actions of a rule (and `block`) run: only when
/// the rule engine is `On`.
fn disruptive_actions_run(t: &Transaction<'_>) -> bool {
    t.rule_engine() == RuleEngine::Enabled
}

/// Whether `a` is a disruptive action, or `block`, which stands for one.
fn is_disruptive(a: &RuleAction) -> bool {
    a.is_disruptive() || matches!(a, RuleAction::Block(_))
}

impl<'a> RuleRun<'_, 'a> {
    fn context(&mut self) -> ActionContext<'_, 'a, 'a> {
        ActionContext::new(self.t, self.rule, self.rm)
    }

    /// Runs the actions that do not depend on the result of the chain, on
    /// every match of the rule: the ones that name the record of a
    /// collection ([`Link::selections`]), then `setvar` (those of
    /// `SecDefaultAction`, the rule's own, then those of
    /// `SecRuleUpdateActionById`) and, for a
    /// `multiMatch` rule that is not a chain child, what describes the
    /// match in its message: `severity`, `logdata`, `msg` and `tag`, the
    /// rule's own that run (see [`Link::own_actions`]) and the ones of
    /// `SecRuleUpdateActionById`.
    ///
    /// [`Link::own_actions`]: crate::rules_set::plan::Link::own_actions
    /// [`Link::selections`]: crate::rules_set::plan::Link::selections
    ///
    /// The `setvar`s that set a score do not run when the chain's scores
    /// are removed (`SecRemoveScoreById`, `...ByTag`,
    /// `ctl:removeScoreById`); the chain's id is then recorded for the
    /// audit log.
    pub(super) fn run_actions_on_match(&mut self) {
        let (rule, actions, link) = (self.rule, self.rule.actions(), self.link);
        let score = link.score;
        let removes_score = score.set && (score.removed || self.t.ctl.removes_score_of_id(score.id));
        let mut removed = false;
        for a in link.selections(rule) {
            crate::ms_dbg!(self.t, 4, "Running [independent] (non-disruptive) action: {}", a.name());
            a.evaluate(&mut self.context());
        }
        for a in link.set_vars(rule) {
            if removes_score && a.sets_a_score() {
                crate::ms_dbg!(
                    self.t,
                    9,
                    "Skipping score setvar `{}' due to SecRemoveScore directive.",
                    String::from_utf8_lossy(&a.key().text())
                );
                removed = true;
                continue;
            }
            crate::ms_dbg!(self.t, 4, "Running [independent] (non-disruptive) action: {}", a.name());
            a.evaluate(&mut self.context());
        }
        if removed && let Some(id) = score.id {
            self.t.outcome.removed_scores.insert(id);
        }

        if rule.has_multi_match() && !rule.continues_chain() {
            let describing = |a: &&RuleAction| stage(a) < Stage::Other;
            for a in link.own_actions(rule).filter(describing) {
                a.evaluate(&mut self.context());
            }
            for a in actions.tags() {
                a.evaluate(&mut self.context());
            }
            for a in link.update_actions.iter().map(|a| &**a).filter(describing) {
                a.evaluate(&mut self.context());
            }
        }
    }

    /// Runs the actions of a rule whose chain matched, with what the rule
    /// set adds to them (the rule's `Link`): the `SecDefaultAction` ones
    /// (a disruptive one only when the rule has `block`),
    /// `tag`, the `SecRuleUpdateActionById` ones, then the rest in their
    /// order, but the ones a `SecRuleUpdateActionById` action replaces
    /// (the plan says which: `Link::own_actions`).
    pub(super) fn run_actions_on_chain_match(&mut self) {
        let (link, rule, actions) = (self.link, self.rule, self.rule.actions());
        for a in &link.default_actions {
            if is_disruptive(a) && !rule.has_block() {
                crate::ms_dbg!(self.t, 4, "Ignoring action: {} (rule does not contain block)", a.name());
            } else {
                self.run_action(a);
            }
        }

        // The tags are for the message, and for the debug log.
        if !link.unreported || crate::DebugSink::debug_enabled(&*self.t, 4) {
            for a in actions.tags() {
                crate::ms_dbg!(self.t, 4, "Running (non-disruptive) action: {}", a.name());
                a.evaluate(&mut self.context());
            }
        }

        for a in &link.update_actions {
            self.run_action(a);
        }

        for a in link.own_actions(rule) {
            match stage(a) {
                // What the rule says about the match.
                Stage::Severity | Stage::LogData | Stage::Msg => a.evaluate(&mut self.context()),
                _ => self.run_action(a),
            }
        }
    }

    /// Runs one action. A disruptive action (or `block`) runs only when
    /// the rule engine is `On`.
    fn run_action(&mut self, a: &RuleAction) {
        let t = &*self.t;
        if a.selects_a_record() {
            // It ran on the match.
            return;
        }
        if !is_disruptive(a) {
            crate::ms_dbg!(t, 9, "Running action: {}", a.name());
        } else if disruptive_actions_run(t) {
            crate::ms_dbg!(t, 4, "Running (disruptive)     action: {}.", a.name());
        } else {
            crate::ms_dbg!(
                t,
                4,
                "Not running any disruptive action (or block): {}. SecRuleEngine is not On.",
                a.name()
            );
            // A challenge that would let the request through keeps the
            // rule from being logged, as when it runs.
            let challenge = match a {
                RuleAction::Challenge(c) => Some(c.level()),
                RuleAction::Block(_) => self.link.block_actions.iter().find_map(|b| match &**b {
                    RuleAction::Challenge(c) => Some(c.level()),
                    _ => None,
                }),
                _ => None,
            };
            if let Some(level) = challenge {
                self.context().challenge_not_run(level);
            }
            return;
        }

        let block_actions = &self.link.block_actions;
        let mut cx = self.context();
        match a {
            // `block` is the disruptive action of SecDefaultAction.
            RuleAction::Block(_) => {
                crate::ms_dbg!(cx, 8, "Marking request as disruptive.");
                for a in block_actions {
                    a.evaluate(&mut cx);
                }
            }
            a => a.evaluate(&mut cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::instance::ModSecurity;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    /// The debug log names an action as the reference manual spells it,
    /// however the rule does.
    #[test]
    fn the_log_names_an_action_by_its_canonical_name() {
        let (mut rules, log) = rules_with_log();
        let conf = "SecRuleEngine On\n\
            SecRule REQUEST_URI \"@contains a\" \"id:1,phase:1,DENY,Status:403,SKIPAFTER:END,AuditLog,ctl:requestBodyAccess=Off\"\n";
        rules.load(conf).unwrap();
        let ms = ModSecurity::new();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
        t.process_uri(b"/a", b"GET", b"1.1");
        t.process_request_headers();
        let text = log.text();
        for line in [
            "Running (disruptive)     action: deny.",
            "Running action: status",
            "Running action: skipAfter",
            "Running action: auditlog",
            "Running action: ctl",
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
    }

    /// The actions that name the record of a collection run before the
    /// `setvar`s of their rule, wherever the rule has them: the `setvar`
    /// writes to that record. (They used to run after: the count was kept
    /// under the key of the rule before, at first the empty one.)
    #[test]
    fn a_setvar_writes_to_the_record_its_rule_names() {
        let mut rules = rules();
        let conf = "SecRuleEngine On\n\
            SecAction \"id:1,phase:1,pass,nolog,setvar:ip.hits=+1,initcol:ip=order-%{REMOTE_ADDR}\"\n\
            SecAction \"id:2,phase:1,pass,nolog,setvar:session.seen=1,setsid:order-s1,setvar:user.seen=1,setuid:order-u1\"\n\
            SecAction \"id:3,phase:1,pass,nolog,setrsc:order-r1,setvar:resource.seen=1\"\n\
            SecRule IP:hits \"@eq 1\" \"id:4,phase:1,pass,nolog,setvar:tx.read=1\"\n";
        rules.load(conf).unwrap();
        let ms = ModSecurity::new();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("192.0.2.33", 1234, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        let c = &t.collections;
        assert_eq!(c.ip.key(), b"order-192.0.2.33");
        assert_eq!(c.ip.get(b"hits", b"").unwrap().as_deref(), Some(&b"1"[..]));
        assert_eq!(
            (c.session.key(), c.user.key(), c.resource.key()),
            (&b"order-s1"[..], &b"order-u1"[..], &b"order-r1"[..])
        );
        for collection in [&c.session, &c.user, &c.resource] {
            assert_eq!(collection.get(b"seen", b"").unwrap().as_deref(), Some(&b"1"[..]));
        }
        assert!(c.tx.get(b"read").is_some(), "the next rule reads the count");
        for (collection, name) in
            [(&c.ip, &b"hits"[..]), (&c.session, b"seen"), (&c.user, b"seen"), (&c.resource, b"seen")]
        {
            collection.remove(name, b"").unwrap();
        }
    }

    /// They run on the match of their rule, as its `setvar`s do: the next
    /// rule of the chain reads the record, and a chain that does not match
    /// leaves it named. Each runs once.
    #[test]
    fn a_chain_reads_the_record_its_first_rule_names() {
        let (mut rules, log) = rules_with_log();
        let conf = "SecRuleEngine On\n\
            SecRule REQUEST_URI \"@contains /\" \"id:1,phase:1,pass,nolog,initcol:ip=order-chain,setvar:ip.flag=7,chain\"\n\
            SecRule IP:flag \"@eq 7\" \"setvar:tx.read=1,chain\"\n\
            SecRule REQUEST_URI \"@contains nothing\" \"setvar:tx.matched=1\"\n";
        rules.load(conf).unwrap();
        let ms = ModSecurity::new();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        assert_eq!(t.collections.ip.key(), b"order-chain");
        assert!(t.collections.tx.get(b"read").is_some());
        assert!(t.collections.tx.get(b"matched").is_none());
        assert_eq!(log.text().matches("Collection `ip' initialized").count(), 1, "{}", log.text());
        t.collections.ip.remove(b"flag", b"").unwrap();
    }
}
