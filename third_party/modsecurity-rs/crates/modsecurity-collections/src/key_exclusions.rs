//! The keys excluded from a variable (`!ARGS:foo`, `!ARGS:/regex/`).

use std::sync::Arc;

use modsecurity_native::regex::Regex;

/// Whether `a` and `b` name the same target or key: `ARGS:password`,
/// `args:Password` and `ARGS:PASSWORD` are one (keys are looked up
/// ignoring case). Every way of removing a target by its name compares
/// with this: `!ARGS:name` in a rule or in `SecRuleUpdateTarget...`, and
/// `ctl:ruleRemoveTargetBy...`.
pub fn same_name(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// A key excluded from a variable (`!ARGS:foo` or `!ARGS:/regex/`).
#[derive(Debug)]
pub enum KeyExclusion {
    /// The keys a regular expression matches: the one of the target that
    /// was written.
    Regex(Arc<Regex>),
    /// One key, compared with [`same_name`].
    String(Vec<u8>),
}

impl KeyExclusion {
    pub fn string(a: &str) -> Self {
        KeyExclusion::String(a.as_bytes().to_vec())
    }

    pub fn matches(&self, a: &[u8]) -> bool {
        match self {
            KeyExclusion::Regex(r) => r.is_match(a),
            KeyExclusion::String(k) => same_name(a, k),
        }
    }
}

/// The keys excluded from a variable.
#[derive(Debug, Default)]
pub struct KeyExclusions(Vec<KeyExclusion>);

impl KeyExclusions {
    pub fn new() -> Self {
        KeyExclusions(Vec::new())
    }

    /// Whether the key `a` is excluded.
    pub fn excludes(&self, a: &[u8]) -> bool {
        self.0.iter().any(|z| z.matches(a))
    }

    pub fn push(&mut self, k: KeyExclusion) {
        self.0.push(k);
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl FromIterator<KeyExclusion> for KeyExclusions {
    fn from_iter<I: IntoIterator<Item = KeyExclusion>>(keys: I) -> Self {
        KeyExclusions(keys.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use modsecurity_native::regex::{Case, Lines};

    #[test]
    fn keys_and_regexes_are_case_insensitive() {
        let mut ke = KeyExclusions::new();
        assert!(ke.is_empty());
        assert!(!ke.excludes(b"id"));
        ke.push(KeyExclusion::string("Id"));
        ke.push(KeyExclusion::Regex(Arc::new(Regex::compile(b"^pass", Case::Insensitive, Lines::Multi).unwrap())));
        assert!(ke.excludes(b"id"));
        assert!(ke.excludes(b"ID"));
        assert!(!ke.excludes(b"idx"));
        assert!(ke.excludes(b"PASSWORD"));
        assert!(!ke.excludes(b"xpass"));
    }
}
