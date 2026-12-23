//! SecRule targets and the resolution of variables by name.
//!
//! [`Variable`] is a SecRule target (`ARGS`, `TX:foo`, `&ARGS`,
//! `!ARGS:id`, ...). Every target is the same struct: its name, its key
//! exclusions and a [`Source`] saying where the values come from.

use crate::rule::Rule;
use crate::transaction::{Transaction, TransactionVariables};
use crate::variables::computed::Computed;
use crate::variables::multi::MultiVariable;
use crate::variables::persistent::Persistent;
use crate::variables::single::SingleVariable;
use crate::variables::variable_value::VariableValue;
use crate::variables::{VariableError, WrittenKey, env, rule, selector_regex, xml};
use modsecurity_native::regex::Regex;
use std::sync::Arc;

pub use modsecurity_collections::key_exclusions::{KeyExclusion, KeyExclusions, same_name};

// ---------------------------------------------------------------------------
// Variable
// ---------------------------------------------------------------------------

type Vars = TransactionVariables;

/// Which entries of a variable with keys are selected: `ARGS`, `ARGS:key`
/// or `ARGS:/regex/` (and the same for `TX`, the persistent collections
/// and `RULE`).
#[derive(Debug)]
pub(crate) enum Selector {
    All,
    Key(String),
    Regex(Arc<Regex>),
}

impl Selector {
    /// The selector a rule wrote, and the name it gives the variable after
    /// its collection: none, the key, or `regex(<expression>)`.
    pub(crate) fn new(selector: WrittenKey) -> Result<(Option<String>, Selector), VariableError> {
        Ok(match selector {
            WrittenKey::None => (None, Selector::All),
            WrittenKey::Name(key) => (Some(key.clone()), Selector::Key(key)),
            WrittenKey::Regex(r) => (Some(format!("regex({r})")), Selector::Regex(Arc::new(selector_regex(&r)?))),
        })
    }
}

/// Where the values of a variable come from.
#[derive(Debug)]
pub(crate) enum Source {
    /// A single valued variable of the transaction (`REQUEST_METHOD`).
    Single(fn(&Vars) -> &SingleVariable),
    /// A multi valued variable of the transaction (`ARGS`).
    Multi(fn(&Vars) -> &MultiVariable, Selector),
    /// The names of a multi valued variable (`ARGS_NAMES`); the function
    /// gives the variable (`ARGS`).
    Names(fn(&Vars) -> &MultiVariable, Selector),
    /// The `TX` collection.
    Tx(Selector),
    /// A persistent collection (`IP`, `GLOBAL`, ...).
    Persistent(Persistent, Selector),
    /// Properties of the rule being evaluated (`RULE:id`).
    Rule(Selector),
    /// The environment (`ENV`, `ENV:name`).
    Env,
    /// `XML`: the whole document, as a placeholder value.
    XmlDocument,
    /// `XML:/xpath`.
    XmlPath,
    /// A value computed on evaluation (`TIME`, `DURATION`, ...).
    Computed(Computed),
    /// `&VAR`: the number of values of `VAR`.
    Count(Box<Variable>),
}

/// What a variable reads of `TX` (see [`Variable::tx_read`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxRead<'a> {
    /// `TX:key`: the value of the key, when it has one.
    Value(&'a str),
    /// `&TX:key`: how many values the key has (0 or 1).
    Count(&'a str),
}

/// A SecRule target: its name, the keys excluded from it and where its
/// values come from.
#[derive(Debug)]
pub struct Variable {
    /// `COLLECTION:name` (`ARGS:foo`), or the collection alone (`ARGS`).
    full_name: String,
    /// The length of the collection part of `full_name`.
    collection_len: usize,
    key_exclusion: KeyExclusions,
    source: Source,
}

impl Variable {
    /// The variable `collection` (`ARGS`), or `collection:name` when it has
    /// a name (`ARGS:foo`).
    pub(crate) fn new(collection: &str, name: Option<&str>, source: Source) -> Self {
        let full_name = match name {
            Some(name) => format!("{collection}:{name}"),
            None => collection.to_string(),
        };
        Variable { full_name, collection_len: collection.len(), key_exclusion: KeyExclusions::new(), source }
    }

    /// `&var`, named like `var`.
    pub fn count(var: Variable) -> Self {
        Variable {
            full_name: var.full_name.clone(),
            collection_len: var.collection_len,
            key_exclusion: KeyExclusions::new(),
            source: Source::Count(Box::new(var)),
        }
    }

    /// The part after the `:` (`foo` of `ARGS:foo`); empty without one.
    pub fn name(&self) -> &str {
        self.full_name.get(self.collection_len + 1..).unwrap_or("")
    }

    /// The collection (`ARGS` of `ARGS:foo`).
    pub fn collection_name(&self) -> &str {
        &self.full_name[..self.collection_len]
    }

    pub fn full_name(&self) -> &str {
        &self.full_name
    }

    pub fn key_exclusion(&self) -> &KeyExclusions {
        &self.key_exclusion
    }

    /// Resolves the variable for `t`, appending the values to `values`. `rule`
    /// is the rule being evaluated, when there is one.
    pub fn evaluate(&self, t: &Transaction<'_>, rule: Option<&Rule>, values: &mut Vec<VariableValue>) {
        let ke = &self.key_exclusion;
        match &self.source {
            Source::Single(get) => get(&t.vars).evaluate_into(values),
            Source::Multi(get, selector) => get(&t.vars).select(selector, ke, t, values),
            Source::Names(get, selector) => get(&t.vars).names().select(selector, ke, t, values),
            Source::Tx(key) => {
                let tx = &t.collections.tx;
                match key {
                    Selector::All => tx.resolve_all(values, ke),
                    Selector::Key(key) => tx.resolve_key(key.as_bytes(), values, ke),
                    Selector::Regex(r) => tx.resolve_regex(r, values, ke),
                }
            }
            Source::Persistent(collection, key) => {
                let binding = t.collections.persistent(*collection);
                let app = t.rules.properties.web_app_id();
                match key {
                    // Every variable of the record (`IP`, `&IP`).
                    Selector::All => t.stored(binding.resolve_names(None, app, values, ke)),
                    Selector::Key(key) => t.stored(binding.resolve(key.as_bytes(), app, values, ke)),
                    Selector::Regex(regex) => t.stored(binding.resolve_names(Some(regex), app, values, ke)),
                }
            }
            Source::Rule(selector) => rule::evaluate(selector, t, rule, values),
            Source::Env => env::evaluate(self, t, values),
            // The key is the variable's (empty) name.
            Source::XmlDocument => values.push(VariableValue::new(self.name().as_bytes(), b"[XML document tree]")),
            Source::XmlPath => xml::evaluate_xpath(self, t, rule, values),
            Source::Computed(c) => c.evaluate(self, t, values),
            Source::Count(var) => {
                let mut counted = Vec::new();
                var.evaluate(t, rule, &mut counted);
                values.push(VariableValue::new(self.full_name.as_bytes(), counted.len().to_string().as_bytes()));
            }
        }
    }

    /// What the variable reads of `TX`, when it is `TX:key` or `&TX:key`
    /// (not the whole collection, nor a regular expression).
    pub(crate) fn tx_read(&self) -> Option<TxRead<'_>> {
        match &self.source {
            Source::Tx(Selector::Key(key)) => Some(TxRead::Value(key)),
            Source::Count(var) => match &var.source {
                Source::Tx(Selector::Key(key)) => Some(TxRead::Count(key)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Whether keys are excluded from the variable, or from the one it
    /// counts.
    pub(crate) fn has_key_exclusions(&self) -> bool {
        let counted = matches!(&self.source, Source::Count(var) if !var.key_exclusion.is_empty());
        counted || !self.key_exclusion.is_empty()
    }

    /// The selection regex, if this is a `COLLECTION:/regex/` variable.
    pub fn regex(&self) -> Option<&Arc<Regex>> {
        match &self.source {
            Source::Multi(_, Selector::Regex(r))
            | Source::Names(_, Selector::Regex(r))
            | Source::Rule(Selector::Regex(r))
            | Source::Tx(Selector::Regex(r))
            | Source::Persistent(_, Selector::Regex(r)) => Some(r),
            _ => None,
        }
    }

    /// Excludes the key of `excluded` (or the keys its regular expression
    /// matches) from this variable, when both are of one collection (names
    /// ignore case): what `!ARGS:foo` does to `ARGS`.
    pub fn exclude(&mut self, excluded: &Variable) {
        if self.collection_name().eq_ignore_ascii_case(excluded.collection_name()) {
            self.key_exclusion.push(match excluded.regex() {
                None => KeyExclusion::string(excluded.name()),
                Some(regex) => KeyExclusion::Regex(Arc::clone(regex)),
            });
        }
    }

    /// Whether `b` is the same target: the same collection and name. A
    /// name ignores case, as its values are looked up ([`same_name`]): for
    /// a persistent collection this is the only place a `!IP:name` can
    /// meet its target, as the keys of its values have the record's key in
    /// them. A regular expression is the same when it is written the same
    /// (`\d` is not `\D`).
    pub fn same_as(&self, b: &Variable) -> bool {
        if self.collection_len != b.collection_len {
            return false;
        }
        if self.regex().is_some() || b.regex().is_some() {
            self.full_name == b.full_name
        } else {
            same_name(self.full_name.as_bytes(), b.full_name.as_bytes())
        }
    }
}

/// The targets a directive names: the variables to inspect, and the ones
/// it excludes (`!ARGS:id`), each in the order they are written.
#[derive(Debug, Default)]
pub struct Targets {
    pub inspected: Vec<Variable>,
    pub excluded: Vec<Variable>,
}

impl Targets {
    /// The variables a rule with these targets inspects: without the ones
    /// excluded by name, and with the keys excluded from the others.
    pub fn of_rule(self) -> Vec<Variable> {
        let mut variables = self.inspected;
        variables.retain(|variable| !self.excluded.iter().any(|excluded| variable.same_as(excluded)));
        for variable in &mut variables {
            // The last exclusion written first.
            for excluded in self.excluded.iter().rev() {
                variable.exclude(excluded);
            }
        }
        variables
    }
}

/// The full names of `vars` joined by `|`.
pub fn variables_to_string<'a, I>(vars: I) -> String
where
    I: IntoIterator<Item = &'a Variable>,
{
    let mut joined = String::new();
    for v in vars {
        if !joined.is_empty() {
            joined.push('|');
        }
        joined.push_str(v.full_name());
    }
    joined
}
