//! `SecRemoveScoreById`, `SecRemoveScoreByTag` and `ctl:removeScoreById`:
//! a rule matches and logs, but does not set its scores. (The regression
//! files `config-remove-score*.json` and `action-ctl-remove-score-by-id.json`
//! are the tests of the ModSecurity fork that has them; these are the rest.)

use crate::audit_log::{Parts, format};
use crate::instance::ModSecurity;
use crate::rules_set::RulesBuilder;
use crate::test_support::{status_of, status_under};
use crate::transaction::Transaction;

/// Rules 10 to 13 match any argument and add to `tx.anomaly_score`;
/// rule 13 also counts its matches in `tx.hits`, which is not a score.
/// Rule 20 denies when there is a score, rule 21 when there is no hit.
const RULES: &str = r#"
SecRule ARGS "@rx ." "id:10,phase:1,pass,nolog,tag:'attack-sqli',setvar:tx.anomaly_score=+5"
SecRule ARGS "@rx ." "id:11,phase:1,pass,nolog,tag:'attack-xss',setvar:tx.anomaly_score=+5"
SecRule ARGS "@rx ." "id:12,phase:1,pass,nolog,setvar:'tx.Inbound_Anomaly_SCORE_pl1=+5'"
SecRule ARGS "@rx ." "id:13,phase:1,pass,nolog,setvar:tx.hits=+1,setvar:tx.anomaly_score=+5"
SecRule TX:anomaly_score|TX:inbound_anomaly_score_pl1 "@gt 0" "id:20,phase:1,deny,status:403"
SecRule &TX:hits "@eq 0" "id:21,phase:1,deny,status:418"
"#;

/// The status of `/?a=1` under `RULES` with `conf` before them.
fn status(conf: &str) -> Option<u16> {
    status_of(&format!("{conf}\n{RULES}"), "/?a=1")
}

#[test]
fn ids_ranges_and_tags() {
    assert_eq!(status(""), Some(403));
    // Every score removed: rule 13 still counts its hit.
    assert_eq!(status("SecRemoveScoreById 10-13"), None);
    assert_eq!(status("SecRemoveScoreById 10 11 12 13"), None);
    assert_eq!(status("SecRemoveScoreById 10\nSecRemoveScoreById 11-13"), None);
    assert_eq!(status("SecRemoveScoreById 10-12"), Some(403));
    assert_eq!(
        status("SecRemoveScoreByTag attack-sqli\nSecRemoveScoreByTag attack-xss\nSecRemoveScoreById 12-13"),
        None
    );
    assert_eq!(status("SecRemoveScoreByTag \"attack-sqli\"\nSecRemoveScoreById 11-13"), None);
    // A tag is compared as written, whole, with its case.
    assert_eq!(status("SecRemoveScoreByTag attack\nSecRemoveScoreById 11-13"), Some(403));
    assert_eq!(status("SecRemoveScoreByTag ATTACK-SQLI\nSecRemoveScoreById 11-13"), Some(403));
}

#[test]
fn ctl_remove_score_by_id() {
    let ctl = |ids: &str| status(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:removeScoreById={ids}\""));
    assert_eq!(ctl("10-13"), None);
    assert_eq!(ctl("10;11;12-13"), None);
    assert_eq!(ctl("10;11;12"), Some(403));
    // After the rules, it changes nothing for them.
    let after = format!("{RULES}\nSecAction \"id:30,phase:1,pass,nolog,ctl:removeScoreById=10-13\"");
    assert_eq!(status_of(&after, "/?a=1"), Some(403));
}

#[test]
fn errors() {
    let error = |conf: &str| {
        let mut rules = RulesBuilder::new();
        rules.load(conf).unwrap_err();
        rules.parser_error()
    };
    let e = error("SecRemoveScoreById 10 x");
    assert!(e.contains("SecRemoveScoreById: failed to load:10 x. Not a number or range: x"), "{e}");
    assert!(error("SecRemoveScoreById 5-2").contains("Invalid range: 5-2"));
    let e = error("SecAction \"id:1,phase:1,pass,ctl:removeScoreById=a\"");
    assert!(e.contains("Not a number or range: a"), "{e}");
}

/// The directives of one configuration apply to the rules of another
/// merged with it (an nginx location and its server).
#[test]
fn merged_configurations() {
    let mut rules = RulesBuilder::new();
    rules.load(&format!("SecRuleEngine On\n{RULES}")).unwrap();
    let mut location = RulesBuilder::new();
    location.load("SecRemoveScoreById 10-11\nSecRemoveScoreByTag nothing").unwrap();
    let mut location2 = RulesBuilder::new();
    location2.load("SecRemoveScoreById 12-13").unwrap();
    rules.merge(&location.build()).unwrap();
    let rules = rules.build();
    assert_eq!(status_under(&rules, "/?a=1"), Some(403));
    let mut rules = rules.into_builder();
    rules.merge(&location2.build()).unwrap();
    assert_eq!(status_under(&rules.build(), "/?a=1"), None);
}

/// A chain is named by its first rule: its scores are removed whichever
/// rule of the chain sets them, and the audit log names its first rule.
/// `SecDefaultAction` and `SecRuleUpdateActionById` scores are removed too.
#[test]
fn chains_defaults_updates_and_the_audit_log() {
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules
        .load(
            "SecRuleEngine On\nSecAuditLogFormat JSON\n\
             SecDefaultAction \"phase:2,pass,nolog,setvar:tx.default_score=+1\"\n\
             SecRule ARGS \"@rx .\" \"id:40,phase:1,pass,nolog,chain\"\n\
                 SecRule ARGS \"@rx 1\" \"setvar:tx.chain_score=+5,setvar:tx.chain_hit=1\"\n\
             SecRule ARGS \"@rx .\" \"id:41,phase:2,pass,nolog,setvar:tx.own=1\"\n\
             SecRule ARGS \"@rx .\" \"id:42,phase:1,pass,nolog\"\n\
             SecRuleUpdateActionById 42 \"setvar:tx.update_score=+1\"\n\
             SecRemoveScoreById 40-42",
        )
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/?a=1", b"GET", b"1.1");
    t.process_request_headers();
    t.process_request_body();
    let tx = |key: &str| t.collections.tx.get(key.as_bytes()).map(|v| String::from_utf8_lossy(v).into_owned());
    for (key, value) in [
        ("chain_score", None),
        ("chain_hit", Some("1")),
        ("default_score", None),
        ("own", Some("1")),
        ("update_score", None),
    ] {
        assert_eq!(tx(key).as_deref(), value, "{key}");
    }
    let entry = String::from_utf8(format::json(&t, Parts::from_letters("AHZ"))).unwrap();
    assert!(entry.contains(r#""messages":[],"score_removals":["40","41","42"]}}"#), "{entry}");
    // Without part H, no messages and no score_removals.
    let entry = String::from_utf8(format::json(&t, Parts::from_letters("AZ"))).unwrap();
    assert!(!entry.contains("score_removals"), "{entry}");
}

/// The debug log says which `setvar` did not run.
#[test]
fn the_debug_log_names_the_score() {
    let (mut rules, captured) = crate::test_support::rules_with_log();
    rules.load(&format!("SecDebugLogLevel 9\nSecRuleEngine On\nSecRemoveScoreById 13\n{RULES}")).unwrap();
    let rules = rules.build();
    status_under(&rules, "/?a=1");
    let text = captured.text();
    assert!(text.contains("Skipping score setvar `anomaly_score' due to SecRemoveScore directive."), "{text}");
    assert!(!text.contains("Skipping score setvar `hits'"), "{text}");
}
