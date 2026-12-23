//! An entry of a rule set: a rule, or a `SecMarker` (a position in the
//! list that `skipAfter` jumps to).

use std::sync::Arc;

use crate::phases::Phase;
use crate::rule::Rule;
use crate::rules_set::marker::Marker;

/// A rule is shared by the rule sets it was merged into and by their
/// plans.
#[derive(Debug, Clone)]
pub enum Entry {
    Marker(Marker),
    Rule(Arc<Rule>),
}

impl Entry {
    /// The phase the entry is in.
    pub fn phase(&self) -> Phase {
        match self {
            Entry::Marker(m) => m.phase,
            Entry::Rule(r) => r.phase(),
        }
    }

    /// How the logs refer to the entry: its id for a `SecRule`,
    /// `file:line` otherwise.
    pub fn reference(&self) -> String {
        match self {
            Entry::Marker(m) => format!("{}:{}", m.file_name, m.line_number),
            Entry::Rule(r) => r.reference(),
        }
    }

    /// The marker, unless this is a rule.
    #[cfg(test)]
    pub fn as_marker(&self) -> Option<&Marker> {
        match self {
            Entry::Marker(m) => Some(m),
            Entry::Rule(_) => None,
        }
    }

    /// The rule, unless this is a marker.
    #[cfg(test)]
    pub fn as_rule(&self) -> Option<&Rule> {
        match self {
            Entry::Rule(r) => Some(r),
            Entry::Marker(_) => None,
        }
    }

    /// The id of a `SecRule` or `SecRuleScript`, which no other of these
    /// may have; `None` for a `SecAction` (whose id is not checked, as in
    /// C++) and a marker.
    pub fn unique_id(&self) -> Option<crate::rule::Id> {
        match self {
            Entry::Rule(r) if !matches!(r.kind(), crate::rule::RuleKind::SecAction) => r.id(),
            _ => None,
        }
    }
}
