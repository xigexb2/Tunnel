//! Plain values (ASCII letters and digits only) are not given to a rule
//! that cannot match one (`Link::skips_plain`): which rules those are, and
//! that a transaction cannot tell.

use super::scenarios::{Call, Scenario, crs, crs_dir, crs_scenarios, see};
use super::*;
use crate::rules_set::Rules;

/// The ids of the rules of the request headers phase of `conf` that skip
/// plain values.
fn skipping(conf: &str) -> Vec<crate::rule::Id> {
    let mut rules = RulesBuilder::new();
    rules.load(conf).unwrap_or_else(|e| panic!("{}: {conf}", e.message()));
    let rules = rules.build();
    let steps = rules.plan().for_phase(Phase::RequestHeaders);
    let skips = |step: &Step| match step {
        Step::Rule { rule, chain } if chain.iter().any(|link| link.skips_plain) => rule.id(),
        _ => None,
    };
    steps.iter().filter_map(skips).collect()
}

#[test]
fn the_rules_that_skip_plain_values() {
    let conf = r#"
        SecRule ARGS "@rx <script" "id:1,phase:1,deny"
        SecRule ARGS "@rx (?i)union\s+select" "id:2,phase:1,deny,t:none,t:urlDecodeUni,t:lowercase,t:cmdLine"
        SecRule ARGS "@pm /etc/passwd ../" "id:3,phase:1,deny"
        SecRule ARGS "@detectSQLi" "id:4,phase:1,deny,t:none,t:urlDecodeUni"
        SecRule ARGS "@detectXSS" "id:5,phase:1,deny"

        SecRule ARGS "@rx select" "id:10,phase:1,deny"
        SecRule ARGS "!@rx <script" "id:11,phase:1,deny"
        SecRule ARGS "@rx <script" "id:12,phase:1,deny,t:base64Decode"
        SecRule ARGS "@rx <script" "id:13,phase:1,deny,t:sqlHexDecode"
        SecRule ARGS "@rx <%{tx.tag}" "id:14,phase:1,deny"
        SecRule ARGS "@pm passwd ../" "id:15,phase:1,deny"
        SecRule ARGS "@contains <script" "id:16,phase:1,deny"
        SecRule ARGS "@rx ^$" "id:17,phase:1,deny"
        SecRule ARGS "!@detectSQLi" "id:18,phase:1,deny"
        SecRule ARGS "@detectXSS" "id:19,phase:1,deny,t:base64Decode"
        SecRule ARGS "@rx [[:<:]]admin[[:>:]]" "id:20,phase:1,deny"
    "#;
    assert_eq!(skipping(conf), [1, 2, 3, 4, 5]);
}

/// The same rules with the debug log at level 9, where every value is
/// given to the operator (and logged).
fn with_every_value(conf: &str) -> String {
    // After the rules: their line numbers are in the messages.
    format!("{conf}\nSecDebugLog /dev/null\nSecDebugLogLevel 9\n")
}

fn load(conf: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.load(conf).unwrap_or_else(|e| panic!("{}: {conf}", e.message()));
    rules.build()
}

#[test]
fn a_transaction_cannot_tell() {
    let conf = r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRule ARGS|ARGS_NAMES "@rx (?i)<script" "id:1,phase:2,pass,log,msg:'tag',setvar:tx.score=+5"
        SecRule ARGS "@rx ^[a-z]+;" "id:2,phase:2,pass,log,capture,t:lowercase,setvar:tx.word=%{tx.0}"
        SecRule ARGS "@pm ../ /etc/" "id:3,phase:2,pass,log,multiMatch,t:urlDecodeUni,t:normalizePath"
        SecRule ARGS "@rx \d+-\d+" "id:4,phase:2,pass,log,chain"
            SecRule ARGS_NAMES "@rx ^a" "setvar:tx.chain=1"
        SecRule ARGS "!@rx ^\w+$" "id:5,phase:2,pass,log,setvar:tx.odd=+1"
        SecRule &ARGS "@gt 0" "id:6,phase:2,pass,log,ctl:ruleRemoveTargetById=7;ARGS:b"
        SecRule ARGS "@rx =" "id:7,phase:2,pass,log,setvar:tx.eq=+1"
        SecRule ARGS|ARGS_NAMES "@detectSQLi" "id:9,phase:2,pass,log,capture,setvar:tx.sqli=%{tx.0}"
        SecRule ARGS|ARGS_NAMES "@detectXSS" "id:10,phase:2,pass,log,t:htmlEntityDecode,setvar:tx.xss=+1"
        SecRule ARGS "!@detectXSS" "id:11,phase:2,pass,log,setvar:tx.inert=+1"
        SecRule ARGS "@rx [[:<:]]admin[[:>:]]" "id:12,phase:2,pass,log,setvar:tx.admin=+1"
        SecRule TX:score "@ge 5" "id:8,phase:2,deny,status:403"
    "#;
    let (gated, every) = (load(conf), load(&with_every_value(conf)));
    for body in [
        "a=1&b=two&c=Three3",
        "a=%3Cscript%3E&b=1",
        "abc=ls%3B&b=LS%3Bx&c=1-2",
        "a=..%2F..%2Fetc%2Fpasswd&b=x%3Dy&c=x%3Dy",
        "a=&b=%20&=c&d",
        "%3Cscript=1&a=10-20&ab=3-4",
        "a=1%27+OR+%271%27%3D%271&b=1union&select=x+onerror%3Dalert(1)&c=union",
        "u=admin&v=admin+x",
    ] {
        let scenario = Scenario {
            uri: "/form?q=plain&r=not%20plain",
            headers: vec![
                ("Host", "example.com".to_string()),
                ("Content-Type", "application/x-www-form-urlencoded".to_string()),
                ("Content-Length", body.len().to_string()),
            ],
            body: body.as_bytes().to_vec(),
            calls: Call::ALL.to_vec(),
            takes_interventions: true,
            tx_vars: Vec::new(),
        };
        assert_eq!(see(&gated, &scenario), see(&every, &scenario), "{body}");
    }
}

/// OWASP CRS at paranoia levels 1 and 4 (when `CRS_DIR` is set): its
/// requests give the same without a debug log and with it at level 9,
/// where every value is given to the operators and nothing else is left
/// out either (`shortcut_tests`). `--nocapture` prints how many rules skip
/// plain values.
#[test]
fn a_transaction_of_owasp_crs_cannot_tell() {
    let Some(dir) = crs_dir() else {
        eprintln!("CRS_DIR is not set: not comparing OWASP CRS with and without plain values");
        return;
    };
    let level_4 = "SecAction \"id:900000,phase:1,pass,t:none,nolog,\
                   setvar:tx.blocking_paranoia_level=4,setvar:tx.detection_paranoia_level=4\"";
    for after_setup in ["", level_4] {
        let gated = crs(&dir, after_setup);
        let every = crs(&dir, &format!("SecDebugLog /dev/null\nSecDebugLogLevel 9\n{after_setup}"));
        let plan = gated.plan();
        let rules = Phase::ALL.iter().flat_map(|&phase| plan.for_phase(phase));
        let (mut links, mut skipping) = (0, 0);
        for step in rules {
            if let Step::Rule { chain, .. } = step {
                links += chain.len();
                skipping += chain.iter().filter(|link| link.skips_plain).count();
            }
        }
        println!("OWASP CRS: {skipping} of {links} rules skip plain values");
        assert!(skipping > 150, "{skipping}");
        for (name, scenario) in crs_scenarios() {
            assert_eq!(see(&gated, &scenario), see(&every, &scenario), "{name}");
        }
    }
}
