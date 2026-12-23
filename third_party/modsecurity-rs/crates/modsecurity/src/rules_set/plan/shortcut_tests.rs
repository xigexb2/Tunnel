//! What the evaluation leaves out because no one can tell: a test of a
//! `TX` variable that does not match is not evaluated ([`TxTest`]), and a
//! rule that reports nothing does not describe its match
//! (`Link::unreported`). Which rules those are, and that a transaction
//! cannot tell: with the debug log at level 9 nothing is left out.

use super::scenarios::{Call, Random, Scenario, call_orders, generate, see, seeds};
use super::*;
use crate::instance::ModSecurity;
use crate::rules_set::Rules;
use crate::transaction::Transaction;

fn load(conf: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.load(conf).unwrap_or_else(|e| panic!("{}: {conf}", e.message()));
    rules.build()
}

/// The same rules with the debug log at level 9.
fn logged(conf: &str) -> Rules {
    // After the rules: their line numbers are in the messages.
    load(&format!("{conf}\nSecDebugLog /dev/null\nSecDebugLogLevel 9\n"))
}

/// The rules of `rules` whose plan is `wanted`: `id`, or `id.n` for the
/// rule `n` of the chain of `id`.
fn rules_that(rules: &Rules, wanted: fn(&Link) -> bool) -> Vec<String> {
    let steps = Phase::ALL.iter().flat_map(|&phase| rules.plan().for_phase(phase));
    let mut found = Vec::new();
    for step in steps {
        if let Step::Rule { rule, chain } = step {
            let id = rule.id().unwrap_or(0);
            let names = (0..chain.len()).map(|n| if n == 0 { id.to_string() } else { format!("{id}.{n}") });
            found.extend(names.zip(chain.iter()).filter(|(_, link)| wanted(link)).map(|(name, _)| name));
        }
    }
    found
}

#[test]
fn the_rules_that_test_a_tx_variable() {
    let conf = r#"
        SecDefaultAction "phase:2,pass,t:lowercase"
        SecRule TX:level "@lt 2" "id:1,phase:1,pass,nolog,skipAfter:END"
        SecRule &TX:level "@eq 0" "id:2,phase:1,pass,setvar:tx.level=1"
        SecRule TX:LEVEL "!@ge 2" "id:3,phase:1,deny,capture,multiMatch"
        SecRule ARGS "@rx a" "id:4,phase:1,pass,chain"
            SecRule TX:level "@le 1" "t:none"
        SecRule TX:level "@gt 1" "id:5,phase:2,pass,t:none"

        SecRule TX:level "@lt %{tx.max}" "id:10,phase:1,pass"
        SecRule TX:level "@streq 2" "id:11,phase:1,pass"
        SecRule TX:level|TX:other "@lt 2" "id:12,phase:1,pass"
        SecRule TX "@lt 2" "id:13,phase:1,pass"
        SecRule TX:/^lev/ "@lt 2" "id:14,phase:1,pass"
        SecRule TX:level "@lt 2" "id:15,phase:1,pass,t:length"
        SecRule ARGS:level "@lt 2" "id:16,phase:1,pass"
        SecRule &ARGS "@eq 0" "id:17,phase:1,pass"
        SecRule TX:level "@lt 2" "id:18,phase:1,pass"
        SecRule TX:level "@lt 2" "id:19,phase:1,pass,sanitiseMatchedBytes"
        SecRule TX:level "@lt 2" "id:20,phase:2,pass"
        SecAction "id:21,phase:1,pass"
        SecRuleUpdateTargetById 18 "ARGS:level"
        SecMarker END
    "#;
    assert_eq!(rules_that(&load(conf), |link| link.tx_test.is_some()), ["1", "2", "3", "4.1", "5"]);
}

#[test]
fn the_rules_that_report_nothing() {
    let conf = r#"
        SecDefaultAction "phase:2,pass,nolog"
        SecRule ARGS "@rx a" "id:1,phase:1,pass,nolog"
        SecAction "id:2,phase:1,pass,nolog,tag:'t'"
        SecRule ARGS "@rx a" "id:3,phase:1,deny,log,nolog"
        SecRule ARGS "@rx a" "id:4,phase:1,pass,noauditlog"
        SecRule ARGS "@rx a" "id:5,phase:1,pass,nolog,noauditlog"
        SecRule ARGS "@rx a" "id:6,phase:2,pass"

        SecRule ARGS "@rx a" "id:10,phase:1,pass"
        SecRule ARGS "@rx a" "id:11,phase:1,pass,nolog,auditlog"
        SecRule ARGS "@rx a" "id:12,phase:1,pass,nolog,log"
        SecRule ARGS "@rx a" "id:13,phase:1,pass,log,noauditlog"
        SecRule ARGS "@rx a" "id:14,phase:1,pass,nolog,multiMatch"
        SecRule ARGS "@rx a" "id:15,phase:1,pass,nolog,chain"
            SecRule ARGS "@rx b" "t:none"
        SecRule ARGS "@rx a" "id:16,phase:2,pass,auditlog"
    "#;
    assert_eq!(rules_that(&load(conf), |link| link.unreported), ["1", "2", "3", "4", "5", "6"]);
}

/// The ids of the rules that reported a message, and the status of the
/// intervention, of a request for `uri` under `conf`; the same without a
/// debug log and with it at level 9.
fn reported(
    conf: &str,
    uri: &'static str,
    takes_interventions: bool,
    connector: &[(&'static str, &'static str)],
) -> String {
    let scenario = Scenario {
        uri,
        headers: Vec::new(),
        body: Vec::new(),
        calls: Call::ALL.to_vec(),
        takes_interventions,
        tx_vars: connector.to_vec(),
    };
    let (seen, all) = (see(&load(conf), &scenario), see(&logged(conf), &scenario));
    assert_eq!(seen, all, "{uri} {takes_interventions} {connector:?}");
    let ids: Vec<String> = seen.messages.iter().map(|(id, _)| id.unwrap_or(0).to_string()).collect();
    let status = seen.after_calls.iter().find_map(|call| call.split_once("status: ")).map(|(_, rest)| &rest[..3]);
    format!("{} {}", ids.join(","), status.unwrap_or("-"))
}

#[test]
fn a_transaction_cannot_tell() {
    let conf = r#"
        SecRuleEngine On
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.level=2,setvar:tx.Mixed=5"
        SecRule TX:level "@lt 2" "id:2,phase:1,pass,nolog,skipAfter:END_A"
        SecRule ARGS:a "@streq 1" "id:3,phase:1,pass,log,msg:'a is 1',setvar:tx.seen=+1"
        SecMarker END_A
        SecRule TX:LEVEL "@ge 2" \
            "id:4,phase:1,pass,nolog,tag:'check',msg:'level %{tx.level}',setvar:tx.high=1,skipAfter:END_B"
        SecRule ARGS:a "@streq 1" "id:5,phase:1,deny,status:500"
        SecMarker END_B
        SecRule &TX:missing "@eq 0" "id:6,phase:1,pass,log,tag:'default',msg:'no value',setvar:tx.missing=7"
        SecRule &TX:missing "@eq 0" "id:7,phase:1,pass,log,msg:'again'"
        SecRule TX:mixed "!@eq 5" "id:8,phase:1,deny,status:500"
        SecRule TX:absent "!@eq 5" "id:9,phase:1,deny,status:500"
        SecRule TX:level "@eq 2" "id:10,phase:2,pass,log,capture,msg:'chain',chain"
            SecRule TX:seen "@eq 1" "t:none,setvar:tx.chained=1"
        SecRule TX:level "@eq 2" "id:11,phase:2,pass,nolog,ctl:ruleRemoveTargetById=12;TX:level"
        SecRule TX:level "@eq 2" "id:12,phase:2,deny,status:500"
        SecRule TX:connector "@eq 3" "id:13,phase:2,pass,log,msg:'set by the connector'"
        SecRule ARGS:b "@streq 1" "id:14,phase:2,deny,status:403,nolog,tag:'quiet'"
        SecRule &TX:chained "@eq 1" "id:15,phase:3,pass,log,msg:'chained'"
        SecRule TX:high "@eq 1" "id:16,phase:5,pass,noauditlog,msg:'never reported'"
    "#;
    assert_eq!(reported(conf, "/?a=1", true, &[]), "3,6,10,15 -");
    assert_eq!(reported(conf, "/?a=0", true, &[]), "6 -");
    // Set by the connector, a key is tested as one a rule set.
    assert_eq!(reported(conf, "/?a=1", true, &[("Connector", "3"), ("missing", "")]), "3,10,13,15 -");
    // An intervention of a rule that reports nothing, taken or left
    // pending (the phases after it then end with their first rule).
    assert_eq!(reported(conf, "/?a=1&b=1", true, &[]), "3,6,10,15 403");
    assert_eq!(reported(conf, "/?a=0&b=1", false, &[]), "6 403");
}

/// With an intervention pending, a phase ends after the first rule it
/// comes to, also when that rule is a test that is not evaluated.
#[test]
fn a_phase_that_starts_with_an_intervention() {
    let conf = r#"
        SecRuleEngine On
        SecAction "id:1,phase:1,deny,status:403,nolog"
        SecRule &TX:a "@eq 1" "id:2,phase:2,pass,nolog"
        SecAction "id:3,phase:2,nolog,status:404"
        SecAction "id:4,phase:3,pass,nolog,setvar:tx.a=1"
        SecAction "id:5,phase:3,nolog,status:404"
    "#;
    for rules in [load(conf), logged(conf)] {
        let ms = ModSecurity::new();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        // The server does not take the intervention. Rule 2 ends the
        // phase: rule 3 does not change the status.
        t.process_request_body();
        assert_eq!(t.outcome.intervention.status(), Some(403));
        // The `pass` of rule 4 drops the intervention, and the phase goes
        // on: rule 5 sets a status.
        t.process_response_headers(200, "HTTP/1.1");
        assert_eq!(t.intervention(), None);
        assert_eq!(t.outcome.intervention.status(), Some(404));
        assert_eq!(t.collections.tx.get(b"a"), Some(&b"1"[..]));
    }
}

/// On generated rule sets (see `generate`): the interventions after each
/// call, the rule messages, the server log, the audit log entry, and `TX`
/// and the skip in progress after each phase are the same without a debug
/// log and with it at level 9. With servers that take the intervention or
/// leave it pending, that leave phases out or call one twice, and with a
/// key the connector set.
#[test]
fn a_transaction_of_a_generated_rule_set_cannot_tell() {
    let (mut rule_sets, mut with_tests, mut with_unreported, mut runs) = (0, 0, 0, 0u64);
    let (mut intercepted, mut with_messages) = (0u64, 0u64);
    for seed in seeds(1500) {
        let conf = generate(seed);
        let mut random = Random::new(seed ^ 0x9e37_79b9_7f4a_7c15);
        let (quiet, logged) = (load(&conf), logged(&conf));
        rule_sets += 1;
        with_tests += usize::from(!rules_that(&quiet, |link| link.tx_test.is_some()).is_empty());
        with_unreported += usize::from(!rules_that(&quiet, |link| link.unreported).is_empty());
        for calls in call_orders(&mut random) {
            for (uri, takes_interventions, tx_vars) in [
                ("/?x=1", false, vec![]),
                ("/?x=1", true, vec![]),
                ("/?x=0", false, vec![(random.pick(&["a", "b", "C", "d"]), random.pick(&["0", "1", "5", "x"]))]),
            ] {
                let scenario = Scenario {
                    uri,
                    headers: Vec::new(),
                    body: b"0123456789".to_vec(),
                    calls: calls.clone(),
                    takes_interventions,
                    tx_vars,
                };
                let (seen, all) = (see(&quiet, &scenario), see(&logged, &scenario));
                assert_eq!(seen, all, "seed {seed}: {scenario:?}\n{conf}");
                runs += 1;
                intercepted += u64::from(seen.after_calls.iter().any(|call| call.contains("Disruptive")));
                with_messages += u64::from(!seen.messages.is_empty());
            }
        }
    }
    println!(
        "{rule_sets} rule sets ({with_tests} with a test of a TX variable, {with_unreported} with a rule that reports \
         nothing), {runs} requests compared ({intercepted} with an intervention, {with_messages} with rule messages)"
    );
    // The rule sets are worth the test.
    assert!(with_tests * 10 > rule_sets * 7 && with_unreported * 10 > rule_sets * 9, "{with_tests} {with_unreported}");
    assert!(intercepted * 20 > runs && with_messages * 50 > runs, "{intercepted} {with_messages} of {runs}");
}
