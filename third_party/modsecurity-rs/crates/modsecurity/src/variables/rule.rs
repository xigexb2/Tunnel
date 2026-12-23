//! The `RULE` variable (`RULE:id`, `RULE:rev`, `RULE:severity`,
//! `RULE:logdata` and `RULE:msg`): properties of the rule being evaluated.
//! Inside a chain, a property the rule does not set is looked up in its
//! chain parents. A rule has no pointer to its parent: the ancestors of
//! the rule being evaluated are in the transaction
//! (`eval.chained_rule_parents`).

use crate::rule::Rule;
use crate::transaction::Transaction;
use crate::variables::variable::Selector;
use crate::variables::variable_origin::VariableOrigin;
use crate::variables::variable_value::VariableValue;

/// The collection name of the `RULE` variable.
pub const RULE: &str = "RULE";
/// The key of `RULE:id`.
pub const RULE_ID: &str = "id";
/// The key of `RULE:rev`.
pub const RULE_REV: &str = "rev";
/// The key of `RULE:severity`.
pub const RULE_SEVERITY: &str = "severity";
/// The key of `RULE:logdata`.
pub const RULE_LOGDATA: &str = "logdata";
/// The key of `RULE:msg`.
pub const RULE_MSG: &str = "msg";

/// The rule of the chain whose chained child is `r`, if `r` is being
/// evaluated as part of a chain.
fn chained_rule_parent<'r>(t: &'r Transaction<'_>, r: &Rule) -> Option<&'r Rule> {
    t.eval.chained_rule_parents.iter().rev().find(|p| p.next_in_chain().is_some_and(|c| std::ptr::eq(c, r))).copied()
}

/// Walks from `rule` up the chain parents and returns what `get` gives
/// for the first rule that has it.
fn find_in_chain<'r, T>(
    t: &'r Transaction<'_>,
    rule: Option<&'r Rule>,
    get: impl Fn(&'r Rule) -> Option<T>,
) -> Option<T> {
    std::iter::successors(rule, |r| chained_rule_parent(t, r)).find_map(get)
}

/// Appends the value of `RULE:key`, with an empty origin, to `values`.
fn push_property(key: &str, value: &[u8], values: &mut Vec<VariableValue>) {
    let mut var = VariableValue::with_collection(RULE.as_bytes(), key.as_bytes(), value);
    var.add_origin(VariableOrigin::default());
    values.push(var);
}

/// `RULE:id`: the id of the rule or of the nearest chain parent with one.
fn id(t: &Transaction<'_>, rule: Option<&Rule>, values: &mut Vec<VariableValue>) {
    if let Some(id) = find_in_chain(t, rule, Rule::id) {
        push_property(RULE_ID, id.to_string().as_bytes(), values);
    }
}

/// `RULE:rev`: the revision of the rule or of the nearest chain parent
/// with one.
fn rev(t: &Transaction<'_>, rule: Option<&Rule>, values: &mut Vec<VariableValue>) {
    if let Some(rev) = find_in_chain(t, rule, |r| Some(r.metadata().rev.as_str()).filter(|rev| !rev.is_empty())) {
        push_property(RULE_REV, rev.as_bytes(), values);
    }
}

/// `RULE:severity`: the severity of the rule or of the nearest chain
/// parent with one.
fn severity(t: &Transaction<'_>, rule: Option<&Rule>, values: &mut Vec<VariableValue>) {
    if let Some(severity) = find_in_chain(t, rule, Rule::severity) {
        push_property(RULE_SEVERITY, severity.to_string().as_bytes(), values);
    }
}

/// `RULE:logdata`: the expanded `logdata` of the rule or of the nearest
/// chain parent with one.
fn log_data(t: &Transaction<'_>, rule: Option<&Rule>, values: &mut Vec<VariableValue>) {
    if let Some((r, log_data)) = find_in_chain(t, rule, |r| Some((r, r.actions().log_data()?)))
        && let Some(text) = expand_rule_text(t, || log_data.string.expand_in_rule(t, r).into_owned())
    {
        push_property(RULE_LOGDATA, &text, values);
    }
}

/// `RULE:msg`: the expanded `msg` of the rule or of the nearest chain
/// parent with one.
fn msg(t: &Transaction<'_>, rule: Option<&Rule>, values: &mut Vec<VariableValue>) {
    if let Some((r, msg)) = find_in_chain(t, rule, |r| Some((r, r.actions().msg()?)))
        && let Some(text) = expand_rule_text(t, || msg.string.expand_in_rule(t, r).into_owned())
    {
        push_property(RULE_MSG, &text, values);
    }
}

/// `expand()`, a rule's `msg` or `logdata` expanded, unless one of them is
/// being expanded already: their macros may name `RULE:msg` and
/// `RULE:logdata`, which are expanded once, and give nothing inside.
fn expand_rule_text(t: &Transaction<'_>, expand: impl FnOnce() -> Vec<u8>) -> Option<Vec<u8>> {
    if t.eval.expanding_rule_text.replace(true) {
        return None;
    }
    let text = expand();
    t.eval.expanding_rule_text.set(false);
    Some(text)
}

/// The properties in the order `RULE` lists them.
type Property = fn(&Transaction<'_>, Option<&Rule>, &mut Vec<VariableValue>);
const PROPERTIES: [(&str, Property); 5] =
    [(RULE_ID, id), (RULE_REV, rev), (RULE_SEVERITY, severity), (RULE_LOGDATA, log_data), (RULE_MSG, msg)];

/// `RULE` (all the properties), `RULE:name` or `RULE:/regex/` (the first
/// property whose name the regex matches).
pub(crate) fn evaluate(selector: &Selector, t: &Transaction<'_>, rule: Option<&Rule>, values: &mut Vec<VariableValue>) {
    match selector {
        Selector::All => {
            for (_, property) in PROPERTIES {
                property(t, rule, values);
            }
        }
        // The element is compared case sensitively. Outside of a rule no
        // property has a value.
        Selector::Key(e) => {
            if let Some((_, property)) = PROPERTIES.iter().find(|(name, _)| e == name) {
                property(t, rule, values);
            }
        }
        Selector::Regex(r) => {
            if let Some((_, property)) = PROPERTIES.iter().find(|(name, _)| r.is_match(name.as_bytes())) {
                property(t, rule, values);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::instance::ModSecurity;
    use crate::rules_set::RulesBuilder;
    use crate::transaction::Transaction;

    /// The macros of `RULE` give the rule's properties in every string of
    /// a rule: `msg`, `logdata`, `tag`, the operator's parameter, in a
    /// `SecRule` and in a `SecAction` (`setvar` in a `SecAction` is the
    /// case of owasp-modsecurity/ModSecurity#3733). (They gave nothing but
    /// in the `setvar` of a `SecRule`.) A `msg` that names `RULE:msg` (or a
    /// `logdata` that names it back) is expanded once: inside, `RULE:msg`
    /// and `RULE:logdata` give nothing.
    #[test]
    fn rule_macros_in_the_strings_of_a_rule() {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(
                r#"
            SecRuleEngine On
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.20=seen-20"
            SecRule TX:20 "@streq seen-%{rule.id}" "id:20,phase:1,pass,log,msg:'rule %{rule.id}',logdata:'%{rule.msg}!',tag:'id-%{rule.id}'"
            SecRule REQUEST_METHOD "@rx ." "id:30,phase:1,pass,log,msg:'m %{rule.msg} %{rule.logdata}',logdata:'d %{rule.msg}'"
            SecAction "id:108,phase:1,pass,log,msg:'action %{rule.id}',setvar:tx.rule_id=%{RULE.id}"
        "#,
            )
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        let messages: Vec<_> = t
            .rule_messages()
            .iter()
            .map(|m| {
                let tags: Vec<_> = m.tags().map(<[u8]>::to_vec).collect();
                (m.message().to_vec(), m.data().to_vec(), tags)
            })
            .collect();
        assert_eq!(
            messages,
            [
                (b"rule 20".to_vec(), b"rule 20!".to_vec(), vec![b"id-20".to_vec()]),
                // Inside the expansion of RULE:msg, RULE:msg and
                // RULE:logdata give nothing: RULE:msg is "m  ", RULE:logdata
                // "d ". The msg is "m " + "m  " + " " + "d ", the logdata
                // "d " + "m  ".
                (b"m m   d ".to_vec(), b"d m  ".to_vec(), vec![]),
                (b"action 108".to_vec(), vec![], vec![]),
            ]
        );
        assert_eq!(t.collections.tx.get(b"rule_id"), Some(&b"108"[..]));
    }
}
