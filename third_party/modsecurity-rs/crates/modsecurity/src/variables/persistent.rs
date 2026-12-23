//! The variables of the persistent collections (`GLOBAL`, `IP`,
//! `RESOURCE`, `SESSION`, `USER`): `COL`, `COL:key` and `COL:/regex/`. Keys are
//! compartmentalised with the collection key set by
//! `initcol`/`setsid`/`setuid` and the `SecWebAppId`.
//!
//! The collection is a value ([`Persistent`]) and the variables of all
//! five are built by [`variable`]. The `RESOURCE` regex naming quirk is
//! kept. C++'s `SESSION` deletion quirk is not: a value is
//! removed where it was stored (`MIGRATION.md`).

use crate::variables::variable::{Selector, Source, Variable};
use crate::variables::{VariableError, WrittenKey};

pub use crate::collection::Persistent;

/// The variable of `collection` with `selector`: `COL`, `COL:key` or
/// `COL:/regex/`.
pub fn variable(collection: Persistent, selector: WrittenKey) -> Result<Variable, VariableError> {
    let (mut name, selector) = Selector::new(selector)?;
    // Sic: the regex variable of RESOURCE is named `RESOURCE::regex(..)`.
    if collection == Persistent::Resource && matches!(selector, Selector::Regex(_)) {
        name = name.map(|name| format!(":{name}"));
    }
    Ok(Variable::new(collection.name(), name.as_deref(), Source::Persistent(collection, selector)))
}

#[cfg(test)]
mod tests {
    use crate::{ModSecurity, RulesBuilder, Transaction};

    /// Whether a request from `client` is denied by `rule`, after the
    /// collection of `client` got `IP.id_a`.
    fn denied(ms: &ModSecurity, client: &str, rule: &str) -> bool {
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine On\n\
                 SecAction \"id:1,phase:1,pass,nolog,initcol:ip=%{{REMOTE_ADDR}}\"\n\
                 SecAction \"id:3,phase:1,pass,nolog,setvar:ip.id_a=1\"\n{rule}\n"
            ))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(ms, &rules, None);
        t.process_connection(client, 1234, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        t.intervention().is_some_and(|it| it.status == 403)
    }

    /// `initcol`, `setvar`, `expirevar` and the targets name a collection
    /// in any case. (`initcol` and `expirevar` used to know only lowercase
    /// names: `expirevar:IP.id_a=0` did nothing.)
    #[test]
    fn collection_names_ignore_case() {
        let ms = ModSecurity::new();
        let rule = "SecRule Ip:id_a \"@eq 1\" \"id:2,phase:1,deny,status:403\"";
        assert!(denied(&ms, "10.0.0.3", rule));
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine On\n\
                 SecAction \"id:1,phase:1,pass,nolog,initcol:IP=%{{REMOTE_ADDR}},setvar:Ip.id_a=1,expirevar:IP.id_a=0\"\n{rule}\n"
            ))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("10.0.0.4", 1234, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        assert!(t.intervention().is_none(), "the variable expired");
    }

    /// `IP:/regex/` is matched with the names of the keys of the
    /// transaction's own collection. (The compartment used to be part of
    /// the expression, searched in the keys of every compartment: an
    /// anchored expression never matched, and one address could select
    /// another's keys.)
    #[test]
    fn regex_keys_of_a_persistent_collection() {
        let ms = ModSecurity::new();
        let rule = |selector: &str| format!("SecRule {selector} \"@eq 1\" \"id:2,phase:1,deny,status:403\"");
        assert!(denied(&ms, "10.0.0.1", &rule("IP:/id_a$/")));
        assert!(denied(&ms, "10.0.0.1", &rule("IP:/^ID_/")));
        assert!(!denied(&ms, "10.0.0.1", &rule("IP:/^d_a/")));

        // The collection of 10.0.0.1 has the key; that of 1000001 has not,
        // although "10.0.0.1" as an expression matches "1000001".
        let other = "SecRule IP:/id_/ \"@eq 1\" \"id:2,phase:1,deny,status:403\"";
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!("SecRuleEngine On\nSecAction \"id:1,phase:1,pass,nolog,initcol:ip=10.0.0.1\"\n{other}\n"))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("10.0.0.2", 1234, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        assert!(t.intervention().is_some_and(|it| it.status == 403), "the key set above is seen");

        let mut rules = RulesBuilder::new();
        rules
            .load(&format!("SecRuleEngine On\nSecAction \"id:1,phase:1,pass,nolog,initcol:ip=10x0y0z1\"\n{other}\n"))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("10.0.0.2", 1234, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        assert!(t.intervention().is_none(), "another compartment");
    }

    /// `IP` is every variable of the transaction's record, `&IP` how many
    /// there are. (Both used to find nothing, as in C++: the record's
    /// compartment was looked up as one key.)
    #[test]
    fn every_variable_of_a_record() {
        let ms = ModSecurity::new();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        // A record of its own: the storage may keep those of earlier runs.
        let record = format!("whole-{}-{now}", std::process::id());
        let status = |set: &str, rule: &str| {
            let mut rules = RulesBuilder::new();
            rules
                .load(&format!(
                    "SecRuleEngine On\n\
                     SecAction \"id:1,phase:1,pass,nolog,initcol:ip={record}\"\n\
                     SecAction \"id:3,phase:1,pass,nolog{set}\"\n\
                     SecRule {rule}\" \"id:2,phase:1,deny,status:403,msg:'%{{MATCHED_VAR_NAME}}'\"\n"
                ))
                .unwrap();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            let status = t.intervention().map(|it| it.status);
            (
                status,
                t.rule_messages().iter().map(|m| String::from_utf8_lossy(&m.message).into_owned()).collect::<Vec<_>>(),
            )
        };
        assert_eq!(status("", "&IP \"@eq 0"), (Some(403), vec!["IP".to_string()]), "an empty record");
        let set = ",setvar:ip.a=1,setvar:ip.b=2";
        assert_eq!(status(set, "&IP \"@eq 2"), (Some(403), vec!["IP".to_string()]));
        assert_eq!(status(set, "IP \"@streq 2"), (Some(403), vec![format!("IP:{record}::::b")]));
        // What earlier requests stored stays; the other records of the
        // storage (an empty record had none) are not counted.
        assert_eq!(status(",setvar:ip.c=3", "&IP \"@eq 3").0, Some(403));
    }

    /// The name of a variable ignores case, in every backend
    /// (`setvar:ip.Score` is `IP:score`); a record's does not: two session
    /// ids that differ in case are two sessions. (LMDB and redb compared
    /// names exactly, and memory compared records ignoring case.)
    #[test]
    fn names_ignore_case_records_do_not() {
        let ms = ModSecurity::new();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let record = format!("Case-{}-{now}", std::process::id());
        let status = |record: &str, set: &str, rule: &str| {
            let mut rules = RulesBuilder::new();
            rules
                .load(&format!(
                    "SecRuleEngine On\n\
                     SecAction \"id:1,phase:1,pass,nolog,initcol:ip={record}\"\n\
                     SecAction \"id:3,phase:1,pass,nolog{set}\"\n\
                     SecRule {rule}\" \"id:2,phase:1,deny,status:403\"\n"
                ))
                .unwrap();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            t.intervention().map(|it| it.status)
        };
        assert_eq!(status(&record, ",setvar:ip.Score=5", "IP:sCORE \"@eq 5"), Some(403));
        assert_eq!(status(&record, ",setvar:ip.SCORE=+1", "IP:score \"@eq 6"), Some(403));
        assert_eq!(status(&record, "", "&IP \"@eq 1"), Some(403), "one variable");
        assert_eq!(status(&record.to_lowercase(), "", "&IP \"@eq 0"), Some(403), "another record");
    }

    /// The collections do not share their records: a session whose id is
    /// a client's address is not that client's `IP` record. (LMDB and redb
    /// kept the five collections in one keyspace.)
    #[test]
    fn collections_do_not_share_records() {
        let ms = ModSecurity::new();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let id = format!("10.{}.{now}", std::process::id());
        let status = |actions: &str, rule: &str| {
            let mut rules = RulesBuilder::new();
            rules
                .load(&format!(
                    "SecRuleEngine On\n\
                     SecAction \"id:1,phase:1,pass,nolog,initcol:ip={id},setsid:{id}\"\n\
                     SecAction \"id:3,phase:1,pass,nolog{actions}\"\n\
                     SecRule {rule}\" \"id:2,phase:1,deny,status:403\"\n"
                ))
                .unwrap();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            t.intervention().map(|it| it.status)
        };
        assert_eq!(status(",setvar:ip.score=5", "IP:score \"@eq 5"), Some(403));
        assert_eq!(status(",setvar:session.score=1", "SESSION:score \"@eq 1"), Some(403));
        assert_eq!(status("", "IP:score \"@eq 5"), Some(403), "the session did not write the client's score");
    }

    /// An exclusion names a variable of the record: `!IP:a` leaves `a` out
    /// of `IP`, `IP:/regex/` and `IP:a`. (It was compared with the stored
    /// key, `<record>::<app>::a`, and excluded nothing.)
    #[test]
    fn exclusions_name_variables() {
        let ms = ModSecurity::new();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let record = format!("excluded-{}-{now}", std::process::id());
        let denied = |target: &str| {
            let mut rules = RulesBuilder::new();
            rules
                .load(&format!(
                    "SecRuleEngine On\n\
                     SecAction \"id:1,phase:1,pass,nolog,initcol:ip={record}\"\n\
                     SecAction \"id:3,phase:1,pass,nolog,setvar:ip.a=1,setvar:ip.ab=2\"\n\
                     SecRule {target} \"@eq 1\" \"id:2,phase:1,deny,status:403\"\n"
                ))
                .unwrap();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            t.intervention().is_some_and(|it| it.status == 403)
        };
        for target in ["IP", "IP:/^a/", "IP:a", "IP|!IP:ab", "IP|!IP:/b$/"] {
            assert!(denied(target), "{target}");
        }
        for target in ["IP|!IP:a", "IP|!IP:A", "IP:/^a/|!IP:a", "IP:a|!IP:a", "IP|!IP:/^a$/"] {
            assert!(!denied(target), "{target}");
        }
    }
}
