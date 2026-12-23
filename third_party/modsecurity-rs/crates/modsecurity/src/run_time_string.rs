//! A string with `%{VAR}` macros, expanded per transaction.

use std::borrow::Cow;
use std::ops::Range;

use crate::rule::Rule;
use crate::transaction::Transaction;
use crate::variables::variable::Variable;

/// A piece of an interpolated string. The variable is boxed so that an
/// element stays small.
#[derive(Debug)]
enum Element {
    Text(Vec<u8>),
    Variable(Box<Variable>),
}

#[derive(Debug)]
enum Content {
    Literal(Vec<u8>),
    // Made only by `append_var`, so it always has a variable.
    Interpolated(Vec<Element>),
}

#[derive(Debug)]
pub struct RunTimeString {
    content: Content,
}

impl Default for RunTimeString {
    fn default() -> Self {
        Self { content: Content::Literal(Vec::new()) }
    }
}

impl RunTimeString {
    pub fn new() -> Self {
        Self::default()
    }

    /// A string made of a single literal.
    pub fn from_text(text: &str) -> Self {
        let mut r = Self::new();
        r.append_text(text);
        r
    }

    /// Appends literal text.
    pub fn append_text(&mut self, text: &str) {
        self.append_bytes(text.as_bytes());
    }

    /// Appends literal bytes.
    pub fn append_bytes(&mut self, text: &[u8]) {
        match &mut self.content {
            Content::Literal(literal) => literal.extend_from_slice(text),
            Content::Interpolated(elements) => match elements.last_mut() {
                Some(Element::Text(literal)) => literal.extend_from_slice(text),
                _ => elements.push(Element::Text(text.to_vec())),
            },
        }
    }

    /// Appends a macro: the variable is expanded at evaluation.
    pub fn append_var(&mut self, var: Variable) {
        let variable = Element::Variable(Box::new(var));
        match &mut self.content {
            Content::Literal(text) => {
                let prefix = std::mem::take(text);
                self.content = Content::Interpolated(vec![Element::Text(prefix), variable]);
            }
            Content::Interpolated(elements) => elements.push(variable),
        }
    }

    pub fn contains_macro(&self) -> bool {
        matches!(self.content, Content::Interpolated(_))
    }

    /// The string in the transaction `t`: the literal text and, for each
    /// macro, the first value of its variable (nothing when it has none).
    /// A string without a macro is borrowed. The macros of `RULE` give
    /// nothing: no rule is being evaluated (the strings of a rule are
    /// expanded with [`Self::expand_in_rule`]).
    pub fn expand(&self, t: &Transaction<'_>) -> Cow<'_, [u8]> {
        self.expand_with(t, None, None)
    }

    /// [`Self::expand`] for a string of `rule` (an action's argument, a
    /// target's key, the operator's parameter), where the macros of `RULE`
    /// (`%{rule.id}`, ...) give the rule's properties, whatever kind of
    /// rule it is.
    pub fn expand_in_rule(&self, t: &Transaction<'_>, rule: &Rule) -> Cow<'_, [u8]> {
        self.expand_with(t, Some(rule), None)
    }

    /// [`Self::expand_in_rule`], with where in the result the values of
    /// its macros are added to `expanded`: the parts that come from the
    /// transaction, which a text log escapes and an encrypted audit log
    /// masks.
    pub fn expand_marked(&self, t: &Transaction<'_>, rule: &Rule, expanded: &mut Vec<Range<usize>>) -> Vec<u8> {
        self.expand_with(t, Some(rule), Some(expanded)).into_owned()
    }

    fn expand_with(
        &self,
        t: &Transaction<'_>,
        rule: Option<&Rule>,
        mut expanded: Option<&mut Vec<Range<usize>>>,
    ) -> Cow<'_, [u8]> {
        let elements = match &self.content {
            Content::Literal(text) => return Cow::Borrowed(text),
            Content::Interpolated(elements) => elements,
        };
        let mut s = Vec::new();
        let mut values = Vec::new();
        for element in elements {
            match element {
                Element::Text(text) => s.extend_from_slice(text),
                Element::Variable(variable) => {
                    values.clear();
                    variable.evaluate(t, rule, &mut values);
                    if let Some(first) = values.first() {
                        let start = s.len();
                        s.extend_from_slice(first.value());
                        if let Some(expanded) = expanded.as_deref_mut() {
                            expanded.push(start..s.len());
                        }
                    }
                }
            }
        }
        Cow::Owned(s)
    }

    /// The string without a transaction: the literal text, the macros give
    /// nothing. What a rule set reads of a string by itself (a tag as
    /// written, a configuration value).
    pub fn text(&self) -> Cow<'_, [u8]> {
        match &self.content {
            Content::Literal(text) => Cow::Borrowed(text),
            Content::Interpolated(elements) => Cow::Owned(
                elements
                    .iter()
                    .filter_map(|e| match e {
                        Element::Text(text) => Some(text.as_slice()),
                        Element::Variable(_) => None,
                    })
                    .flatten()
                    .copied()
                    .collect(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::ModSecurity;
    use crate::phases::Phase;
    use crate::rules_set::RulesBuilder;
    use crate::variables::{WrittenKey, new_variable};

    fn variable(name: &str, key: &str) -> Variable {
        new_variable(name, WrittenKey::Name(key.into())).unwrap()
    }

    #[test]
    fn literal_fragments_preserve_bytes_and_can_be_borrowed() {
        let mut string = RunTimeString::new();
        assert_eq!(*string.text(), *b"");
        string.append_text("a");
        string.append_bytes(b"\0\xff");
        string.append_text("");
        string.append_text("z");
        assert!(!string.contains_macro());
        assert!(matches!(string.text(), Cow::Borrowed(b"a\0\xffz")));
        let (ms, rules) = (ModSecurity::new(), RulesBuilder::new());
        let rules = rules.build();
        let transaction = Transaction::new(&ms, &rules, None);
        assert!(matches!(string.expand(&transaction), Cow::Borrowed(b"a\0\xffz")));
    }

    #[test]
    fn interpolation_keeps_first_value_missing_values_and_literal_order() {
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new();
        let rules = rules.build();
        let mut transaction = Transaction::new(&ms, &rules, None);
        transaction.vars.args.set(b"key", b"first", 0);
        transaction.vars.args.set(b"key", b"second", 0);

        let mut string = RunTimeString::from_text("[");
        string.append_var(variable("ARGS", "key"));
        string.append_var(variable("ARGS", "missing"));
        string.append_text("]");
        string.append_bytes(b"\xff");
        assert!(string.contains_macro());
        assert_eq!(*string.text(), *b"[]\xff");
        assert_eq!(*string.expand(&transaction), *b"[second]\xff");

        let mut only_variable = RunTimeString::new();
        only_variable.append_var(variable("ARGS", "missing"));
        assert!(only_variable.contains_macro());
        assert_eq!(*only_variable.text(), *b"");
    }

    #[test]
    /// `RULE` gives the properties of any kind of rule: a `SecAction` as a
    /// `SecRule`. (C++ gives them for a `SecRule` only: issue
    /// owasp-modsecurity/ModSecurity#3733.)
    fn rule_macros_receive_every_kind_of_rule() {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(
                r#"
            SecAction "id:10,phase:1,pass"
            SecRule ARGS "@rx x" "id:20,phase:1,pass"
        "#,
            )
            .unwrap();
        let rules = rules.build();
        let transaction = Transaction::new(&ms, &rules, None);
        let mut string = RunTimeString::new();
        string.append_var(variable("RULE", "id"));
        let phase = rules.by_phase.for_phase(Phase::RequestHeaders);
        assert_eq!(*string.expand_in_rule(&transaction, phase[0].as_rule().unwrap()), *b"10");
        assert_eq!(*string.expand_in_rule(&transaction, phase[1].as_rule().unwrap()), *b"20");
        assert_eq!(*string.expand(&transaction), *b"");
    }
}
