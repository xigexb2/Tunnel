//! What the rule being evaluated matched so far: `MATCHED_VAR`,
//! `MATCHED_VAR_NAME`, `MATCHED_VARS` and `MATCHED_VARS_NAMES`.
//!
//! Every match of every rule is recorded, and few rules read these
//! variables (a chained rule, a macro of `logdata`, `sanitiseMatched`).
//! So a match is only written down, in buffers that are reused from rule
//! to rule, and a variable is built from that when something reads it.

use std::cell::OnceCell;

use crate::variables::multi::MultiVariable;
use crate::variables::single::SingleVariable;

/// A recorded match: where its name and its value are in
/// [`Matches::bytes`] (the value follows the name), and where the value
/// is in the request.
#[derive(Debug, Clone)]
struct Match {
    name: usize,
    value: usize,
    end: usize,
    offset: usize,
}

/// What a variable takes of a match: its name or its value.
type Pick = for<'a> fn(&'a [u8], &'a [u8]) -> &'a [u8];

#[derive(Debug, Clone, Default)]
pub struct Matches {
    /// The names and values of the matches, one after the other.
    bytes: Vec<u8>,
    matches: Vec<Match>,
    /// The variables, built when they are read and dropped when the
    /// matches change.
    variables: Variables,
}

#[derive(Debug, Clone, Default)]
struct Variables {
    var: OnceCell<SingleVariable>,
    var_name: OnceCell<SingleVariable>,
    vars: OnceCell<MultiVariable>,
    vars_names: OnceCell<MultiVariable>,
}

impl Matches {
    /// Records a matched target: its `name` (`ARGS:a`), its (transformed)
    /// `value`, and where in the request it is.
    pub(crate) fn record(&mut self, name: &[u8], value: &[u8], offset: usize) {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(name);
        self.bytes.extend_from_slice(value);
        self.matches.push(Match { name: start, value: start + name.len(), end: self.bytes.len(), offset });
        self.variables = Variables::default();
    }

    /// Forgets the matches (after each rule).
    pub(crate) fn clear(&mut self) {
        // Nothing was built when nothing was read.
        if !self.matches.is_empty() {
            self.bytes.clear();
            self.matches.clear();
        }
        self.variables = Variables::default();
    }

    /// The matches in order: the name, the value, and where the value is
    /// in the request.
    pub(crate) fn iter(&self) -> impl DoubleEndedIterator<Item = (&[u8], &[u8], usize)> {
        self.matches.iter().map(|m| (&self.bytes[m.name..m.value], &self.bytes[m.value..m.end], m.offset))
    }

    /// `MATCHED_VAR`: the value of the last match.
    pub fn var(&self) -> &SingleVariable {
        self.variables.var.get_or_init(|| self.last("MATCHED_VAR", |_, value| value))
    }

    /// `MATCHED_VAR_NAME`: the name of the last match.
    ///
    /// Its origin is the value's offset with the length of the name. The
    /// name (`ARGS:a`) is not in the request, but the regression suite
    /// (`offset-variable-replaced.json`) expects a reference
    /// `v<offset>,<length of the name>` for it. `MATCHED_VARS_NAMES` is
    /// the same.
    pub fn var_name(&self) -> &SingleVariable {
        self.variables.var_name.get_or_init(|| self.last("MATCHED_VAR_NAME", |name, _| name))
    }

    /// `MATCHED_VARS`: the value of every match, under its name.
    pub fn vars(&self) -> &MultiVariable {
        self.variables.vars.get_or_init(|| self.all("MATCHED_VARS", |_, value| value))
    }

    /// `MATCHED_VARS_NAMES`: the name of every match, under itself.
    pub fn vars_names(&self) -> &MultiVariable {
        self.variables.vars_names.get_or_init(|| self.all("MATCHED_VARS_NAMES", |name, _| name))
    }

    /// The variable `variable`, with what `pick` takes of the last match
    /// (empty when there is none).
    fn last(&self, variable: &'static str, pick: Pick) -> SingleVariable {
        let mut single = SingleVariable::new(variable);
        if let Some((name, value, offset)) = self.iter().next_back() {
            single.set(pick(name, value), offset);
        }
        single
    }

    /// The variable `variable`, with what `pick` takes of each match under
    /// the name of the match.
    fn all(&self, variable: &'static str, pick: Pick) -> MultiVariable {
        let mut multi = MultiVariable::new(variable);
        for (name, value, offset) in self.iter() {
            multi.set(name, pick(name, value), offset);
        }
        multi
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::variables::variable_origin::VariableOrigin;
    use crate::variables::variable_value::VariableValue;

    fn single(v: &SingleVariable) -> VariableValue {
        let mut values = Vec::new();
        v.evaluate_into(&mut values);
        values.remove(0)
    }

    fn multi(v: &MultiVariable) -> Vec<VariableValue> {
        let mut values = Vec::new();
        v.resolve(&mut values);
        values
    }

    /// The four variables are what was recorded, with where the value is
    /// in the request; a variable that was read follows the next match,
    /// and nothing is left after the rule.
    #[test]
    fn variables_follow_the_matches() {
        let mut matches = Matches::default();
        assert_eq!((single(matches.var()).value(), single(matches.var()).origin().len()), (&b""[..], 0));
        assert!(multi(matches.vars()).is_empty());

        matches.record(b"ARGS:a", b"one", 5);
        assert_eq!(single(matches.var()).value(), b"one");
        matches.record(b"ARGS:b", b"", 9);
        matches.record(b"REQUEST_URI", b"/three", 0);

        let var = single(matches.var());
        assert_eq!((var.key_with_collection(), var.value()), (&b"MATCHED_VAR"[..], &b"/three"[..]));
        assert_eq!(var.origin(), &[VariableOrigin { offset: 0, length: 6 }]);
        let name = single(matches.var_name());
        assert_eq!((name.key_with_collection(), name.value()), (&b"MATCHED_VAR_NAME"[..], &b"REQUEST_URI"[..]));
        assert_eq!(name.origin(), &[VariableOrigin { offset: 0, length: 11 }]);

        let vars = multi(matches.vars());
        let seen = |values: &[VariableValue]| -> Vec<(String, String)> {
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            values.iter().map(|v| (text(v.key_with_collection()), text(v.value()))).collect()
        };
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(
            seen(&vars),
            [
                pair("MATCHED_VARS:ARGS:a", "one"),
                pair("MATCHED_VARS:ARGS:b", ""),
                pair("MATCHED_VARS:REQUEST_URI", "/three")
            ]
        );
        assert_eq!(vars[0].origin(), &[VariableOrigin { offset: 5, length: 3 }]);
        let names = multi(matches.vars_names());
        assert_eq!(
            seen(&names),
            [
                pair("MATCHED_VARS_NAMES:ARGS:a", "ARGS:a"),
                pair("MATCHED_VARS_NAMES:ARGS:b", "ARGS:b"),
                pair("MATCHED_VARS_NAMES:REQUEST_URI", "REQUEST_URI")
            ]
        );
        assert_eq!(names[1].origin(), &[VariableOrigin { offset: 9, length: 6 }]);

        matches.clear();
        assert_eq!(single(matches.var_name()).value(), b"");
        assert!(multi(matches.vars_names()).is_empty());
        assert_eq!(matches.iter().count(), 0);
    }
}
