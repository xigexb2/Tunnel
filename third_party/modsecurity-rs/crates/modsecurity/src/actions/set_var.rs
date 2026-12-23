//! `setvar:tx.name=value`, `setvar:tx.name=+N`, `setvar:tx.name=-N`,
//! `setvar:tx.name`, `setvar:!tx.name` — creates, updates or removes a
//! variable of the TX or of a persistent collection.

use std::borrow::Cow;

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::collection::Persistent;
use crate::run_time_string::RunTimeString;
use crate::transaction::Transaction;
use modsecurity_codec::cnum::atoll;

/// What a `setvar` does to its variable, with the operand it needs:
/// `=value`, `=+N`, `=-N`, the name alone (sets 1), and `!` (removes).
#[derive(Debug)]
pub enum SetVarOperation {
    Set(RunTimeString),
    Add(RunTimeString),
    Subtract(RunTimeString),
    SetToOne,
    Unset,
}

/// Where a `setvar` writes: `TX` or a persistent collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    Tx,
    Persistent(Persistent),
}

impl Destination {
    /// The collection named `name` (`tx`, `ip`, ..., in any case).
    pub fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("TX") {
            return Some(Destination::Tx);
        }
        Persistent::parse(name.as_bytes()).map(Destination::Persistent)
    }

    fn name(self) -> &'static str {
        match self {
            Destination::Tx => "TX",
            Destination::Persistent(collection) => collection.name(),
        }
    }

    pub(crate) fn store(self, t: &mut Transaction<'_>, key: &[u8], value: &[u8]) {
        match self {
            Destination::Tx => t.collections.tx.set(key, value),
            Destination::Persistent(collection) => {
                let stored = t.collections.persistent(collection).set(key, t.rules.properties.web_app_id(), value);
                t.stored(stored);
            }
        }
    }

    pub(crate) fn remove(self, t: &mut Transaction<'_>, key: &[u8]) {
        match self {
            Destination::Tx => t.collections.tx.remove(key),
            Destination::Persistent(collection) => {
                let removed = t.collections.persistent(collection).remove(key, t.rules.properties.web_app_id());
                t.stored(removed);
            }
        }
    }
}

/// `setvar`: the collection, the key (which may hold macros) and what is
/// done to its value.
#[derive(Debug)]
pub struct SetVar {
    destination: Destination,
    key: RunTimeString,
    operation: SetVarOperation,
    /// Whether it sets a score (see [`SetVar::sets_a_score`]).
    score: bool,
}

impl SetVar {
    pub fn new(destination: Destination, key: RunTimeString, operation: SetVarOperation) -> Self {
        let score = key.text().to_ascii_lowercase().windows(5).any(|w| w == b"score");
        Self { destination, key, operation, score }
    }

    /// Whether it sets a score, which `SecRemoveScoreById`,
    /// `SecRemoveScoreByTag` and `ctl:removeScoreById` remove: its key, as
    /// written without its macros, has `score` in it, in any case
    /// (`tx.inbound_anomaly_score_pl1`, `tx.xss_score`).
    pub(crate) fn sets_a_score(&self) -> bool {
        self.score
    }

    /// The key it writes, as written (it may hold macros).
    pub(crate) fn key(&self) -> &RunTimeString {
        &self.key
    }
}

impl Action for SetVar {
    fn name(&self) -> &'static str {
        "setvar"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        // Part of the engine: resolves and writes any variable.
        let (t, rule) = cx.engine();
        let key = self.key.expand_in_rule(t, rule);
        let value = match &self.operation {
            SetVarOperation::Set(value) => value.expand_in_rule(t, rule),
            SetVarOperation::SetToOne => Cow::Borrowed(&b"1"[..]),
            SetVarOperation::Unset => return self.destination.remove(t, &key),
            // The result stops at the ends of the 64 bit range.
            SetVarOperation::Add(amount) => {
                let amount = atoll(&amount.expand_in_rule(t, rule));
                return self.update(t, &key, |value| value.saturating_add(amount));
            }
            SetVarOperation::Subtract(amount) => {
                let amount = atoll(&amount.expand_in_rule(t, rule));
                return self.update(t, &key, |value| value.saturating_sub(amount));
            }
        };
        self.log_saved(t, &key, &value);
        self.destination.store(t, &key, &value);
    }
}

impl SetVar {
    /// Sets the variable to what `change` makes of its value, which counts
    /// as the integer it starts with, 0 when it starts with none.
    fn update(&self, t: &mut Transaction<'_>, key: &[u8], change: impl Fn(i64) -> i64) {
        let changed = |value: Option<&[u8]>| change(value.map_or(0, atoll)).to_string().into_bytes();
        match self.destination {
            Destination::Tx => {
                let value = changed(t.collections.tx.get(key));
                self.log_saved(t, key, &value);
                self.destination.store(t, key, &value);
            }
            // A persistent collection is shared with the other
            // transactions, threads and processes: it reads and writes the
            // value in one step, so that no other one's change in between
            // is lost.
            Destination::Persistent(collection) => {
                let app = t.rules.properties.web_app_id();
                let updated = t.collections.persistent(collection).update(key, app, &mut |value| changed(value));
                if let Some(value) = t.stored(updated.map(Some)) {
                    self.log_saved(t, key, &value);
                }
            }
        }
    }

    fn log_saved(&self, t: &Transaction<'_>, key: &[u8], value: &[u8]) {
        crate::ms_dbg!(
            t,
            8,
            "Saving variable: {}:{} with value: {}",
            self.destination.name(),
            String::from_utf8_lossy(key),
            String::from_utf8_lossy(value)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    use SetVarOperation::{Add, Set, SetToOne, Subtract, Unset};

    fn setvar(name: &str, operation: SetVarOperation) -> SetVar {
        SetVar::new(Destination::Tx, rts(name), operation)
    }

    #[test]
    fn operations() {
        let ms = ModSecurity::new();
        let rules = rules();
        let r = rule(vec![]);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        let mut rm = RuleMessage::new(&r);
        let tx = |t: &Transaction<'_>, k: &str| t.collections.tx.get(k.as_bytes()).map(<[u8]>::to_vec);

        setvar("foo", Set(rts("abc"))).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(tx(&t, "foo"), Some(b"abc".to_vec()));
        assert!(has_log(&t, "Saving variable: TX:foo with value: abc"));

        setvar("one", SetToOne).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(tx(&t, "one"), Some(b"1".to_vec()));

        setvar("score", Add(rts("5"))).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(tx(&t, "score"), Some(b"5".to_vec()));
        setvar("score", Add(rts("10"))).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(tx(&t, "score"), Some(b"15".to_vec()));
        setvar("score", Subtract(rts("20"))).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(tx(&t, "score"), Some(b"-5".to_vec()));
        assert!(has_log(&t, "Saving variable: TX:score with value: -5"));

        // Non numeric operands count as 0.
        setvar("score", Add(rts("x"))).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(tx(&t, "score"), Some(b"-5".to_vec()));
        setvar("foo", Add(rts("3"))).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(tx(&t, "foo"), Some(b"3".to_vec()));
        // A number beyond 32 bits is a number.
        setvar("big", Add(rts("99999999999"))).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(tx(&t, "big"), Some(b"99999999999".to_vec()));

        setvar("foo", Unset).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(tx(&t, "foo"), None);
        assert!(!has_log(&t, "Saving variable: TX:foo with value: "));
    }

    #[test]
    fn arithmetic_is_64_bit_on_the_integer_a_value_starts_with() {
        let ms = ModSecurity::new();
        let rules = rules();
        let r = rule(vec![]);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        let mut rm = RuleMessage::new(&r);
        for (previous, operand, subtract, expected) in [
            // Beyond 32 bits. (C++ computes in `int`: the first two wrap
            // around, and a value that does not fit an `int` counts as 0,
            // so the next two give 1 and 7.)
            ("2147483647", "1", false, "2147483648"),
            ("-2147483648", "1", true, "-2147483649"),
            ("2147483648", "1", false, "2147483649"),
            ("7", "-2147483649", false, "-2147483642"),
            // At the ends of the range.
            ("9223372036854775807", "1", false, "9223372036854775807"),
            ("-9223372036854775808", "1", true, "-9223372036854775808"),
            ("2suffix", " \t+3tail", false, "5"),
            ("2\0tail", "3", false, "5"),
            ("7", "", false, "7"),
            ("text", "4", false, "4"),
        ] {
            t.collections.tx.set(b"score", previous.as_bytes());
            let operation = if subtract { Subtract(rts(operand)) } else { Add(rts(operand)) };
            setvar("score", operation).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
            assert_eq!(t.collections.tx.get(b"score").unwrap(), expected.as_bytes());
        }
    }

    #[test]
    fn parsed_operations_expand_macros_before_updating() {
        let ms = ModSecurity::new();
        let mut rules = crate::rules_set::RulesBuilder::new();
        rules
            .load(
                r#"
            SecRuleEngine On
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.key=score,setvar:tx.score=4"
            SecAction "id:2,phase:1,pass,nolog,setvar:tx.%{tx.key}=+%{tx.score},setvar:tx.score=-3"
            SecAction "id:3,phase:1,pass,nolog,setvar:tx.one,setvar:tx.empty=%{tx.missing},setvar:!tx.key"
        "#,
            )
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        for (key, expected) in
            [(&b"score"[..], Some(&b"5"[..])), (b"one", Some(&b"1"[..])), (b"empty", Some(&b""[..])), (b"key", None)]
        {
            assert_eq!(t.collections.tx.get(key), expected);
        }
    }

    /// `=+` and `=-` read the key they write, also when it is named with a
    /// macro of the rule (`%{rule.id}`, which a `SecRule` expands) or with
    /// a macro that expands to nothing.
    #[test]
    fn arithmetic_reads_the_key_it_writes() {
        let ms = ModSecurity::new();
        let mut rules = crate::rules_set::RulesBuilder::new();
        rules
            .load(
                r#"
            SecRuleEngine On
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.5_n=10,setvar:tx.6_n=20,setvar:tx.other=7"
            SecRule REQUEST_METHOD "@rx ." "id:5,phase:1,pass,nolog,setvar:tx.%{rule.id}_n=+1"
            SecRule REQUEST_METHOD "@rx ." "id:6,phase:1,pass,nolog,setvar:tx.%{rule.id}_n=-1"
            SecAction "id:7,phase:1,pass,nolog,setvar:tx.%{tx.missing}=+1"
        "#,
            )
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        assert_eq!(t.collections.tx.get(b"5_n"), Some(&b"11"[..]));
        assert_eq!(t.collections.tx.get(b"6_n"), Some(&b"19"[..]));
        // A key that expands to nothing is the empty key, not every one.
        assert_eq!(t.collections.tx.get(b""), Some(&b"1"[..]));
    }

    /// Transactions on several threads add to one value of a persistent
    /// collection: none of the additions is lost (each reads and writes the
    /// value in one step of the storage).
    #[test]
    fn concurrent_additions_to_a_persistent_collection_are_all_counted() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let ip = format!("setvar-{}-{now}", std::process::id());
        let ms = ModSecurity::new();
        let mut rules = crate::rules_set::RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine On\n\
                 SecAction \"id:1,phase:1,pass,nolog,initcol:ip={ip}\"\n\
                 SecAction \"id:2,phase:1,pass,nolog,setvar:ip.hits=+1\"\n\
                 SecRule IP:hits \"@eq 401\" \"id:3,phase:1,deny,status:403,nolog\"\n"
            ))
            .unwrap();
        let rules = rules.build();
        let request = || {
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            t.intervention().map(|i| i.status)
        };
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| (0..50).for_each(|_| assert_eq!(request(), None)));
            }
        });
        // The 401st addition.
        assert_eq!(request(), Some(403));
    }

    /// A `setvar` of `SecDefaultAction` or of `SecRuleUpdateActionById`
    /// runs on every match of the rule, as the rule's own do: three
    /// matching arguments count three. (They ran once, when the rule's
    /// chain matched, owasp-modsecurity/ModSecurity#3765, #3707.)
    #[test]
    fn default_and_update_setvars_count_every_match() {
        let ms = ModSecurity::new();
        let mut rules = crate::rules_set::RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecDefaultAction \"phase:1,log,pass,setvar:tx.default=+1\"\n\
                 SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,setvar:tx.own=+1\"\n\
                 SecRuleUpdateActionById 1 \"setvar:tx.updated=+1\"\n\
                 SecRule ARGS:a \"@rx x\" \"id:2,phase:1,pass,chain\"\n\
                 SecRule ARGS:none \"@rx x\" \"setvar:tx.chained=+1\"\n",
            )
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/?a=x&b=x&c=x", b"GET", b"1.1");
        t.process_request_headers();
        let tx = |name: &str| t.collections.tx.get(name.as_bytes()).map(<[u8]>::to_vec);
        assert_eq!(tx("own"), Some(b"3".to_vec()));
        // Rule 1's three matches, and rule 2's one: its chain does not
        // match, but its own match counts, as its own setvars would.
        assert_eq!(tx("default"), Some(b"4".to_vec()));
        assert_eq!(tx("updated"), Some(b"3".to_vec()));
        assert_eq!(tx("chained"), None);
    }
}
