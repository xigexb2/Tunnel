//! Transaction-owned variables (`TX`).
//!
//! TX has no persistence or expiry actions. Mutation requires the owning
//! transaction; reads borrow bytes without locks or cleanup side effects.
//! Names compare without case, and the whole collection is visited in the
//! order of its names.

use std::borrow::Cow;

use crate::KeyExclusions;
use modsecurity_native::regex::Regex;
use modsecurity_types::variable_value::VariableValue;

/// A variable.
struct Entry {
    /// The name in lower case: what the variables are sorted and found by.
    key: Vec<u8>,
    /// The variable as a rule sees it: `TX:name`, with the name as it was
    /// first written, and the value. A rule that reads it shares it.
    variable: VariableValue,
}

/// The variables, sorted by lowercased name. A transaction has tens of
/// them and looks one up far more often than it adds one.
pub struct TxVariables {
    entries: Vec<Entry>,
}

impl Default for TxVariables {
    fn default() -> Self {
        // Room for the variables of a usual rule set, so that the first
        // ones do not move the vector again and again.
        Self { entries: Vec::with_capacity(64) }
    }
}

/// `name` in lower case. Most names are written so, and are not copied.
fn lowercased(name: &[u8]) -> Cow<'_, [u8]> {
    if name.iter().any(u8::is_ascii_uppercase) { Cow::Owned(name.to_ascii_lowercase()) } else { Cow::Borrowed(name) }
}

impl TxVariables {
    /// Where the variable `key` (in lower case) is, or where it goes.
    fn position(&self, key: &[u8]) -> Result<usize, usize> {
        self.entries.binary_search_by(|entry| entry.key.as_slice().cmp(key))
    }

    /// The variable `key`, in any case.
    fn find(&self, key: &[u8]) -> Option<&VariableValue> {
        let at = self.position(&lowercased(key)).ok()?;
        Some(&self.entries[at].variable)
    }

    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.find(key).map(VariableValue::value)
    }

    /// Sets the value of `key`, the only one it has. A key that is there
    /// already, in any case, keeps its spelling.
    pub fn set(&mut self, key: &[u8], value: &[u8]) {
        let lowercased = lowercased(key);
        match self.position(&lowercased) {
            Ok(at) => self.entries[at].variable.set_value(value),
            Err(at) => {
                let variable = VariableValue::with_collection(b"TX", key, value);
                self.entries.insert(at, Entry { key: lowercased.into_owned(), variable });
            }
        }
    }

    pub fn remove(&mut self, key: &[u8]) {
        if let Ok(at) = self.position(&lowercased(key)) {
            self.entries.remove(at);
        }
    }

    /// The variables that `exclusions` leave, in the order of their names.
    fn all<'a>(&'a self, exclusions: &'a KeyExclusions) -> impl Iterator<Item = &'a VariableValue> {
        self.entries.iter().map(|entry| &entry.variable).filter(|variable| !exclusions.excludes(variable.key()))
    }

    /// Appends the values of every key.
    pub fn resolve_all(&self, out: &mut Vec<VariableValue>, exclusions: &KeyExclusions) {
        out.extend(self.all(exclusions).cloned());
    }

    /// Appends the value of `key`, under the spelling asked for (the
    /// resolutions of the whole collection and by expression report the
    /// stored one).
    pub fn resolve_key(&self, key: &[u8], out: &mut Vec<VariableValue>, exclusions: &KeyExclusions) {
        if !exclusions.excludes(key)
            && let Some(variable) = self.find(key)
        {
            // The stored variable is shared when it is spelled as asked.
            out.push(if variable.key() == key {
                variable.clone()
            } else {
                VariableValue::with_collection(b"TX", key, variable.value())
            });
        }
    }

    /// Appends the values whose key matches `regex`.
    pub fn resolve_regex(&self, regex: &Regex, out: &mut Vec<VariableValue>, exclusions: &KeyExclusions) {
        out.extend(self.all(exclusions).filter(|variable| regex.is_match(variable.key())).cloned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_binary_and_case_insensitive_values() {
        let mut tx = TxVariables::default();
        assert_eq!(tx.get(b"name"), None);
        tx.set(b"Name", b"\xff\0value");
        assert_eq!(tx.get(b"NAME"), Some(&b"\xff\0value"[..]));
        tx.set(b"name", b"");
        assert_eq!(tx.get(b"NAME"), Some(&b""[..]));
        let mut out = Vec::new();
        tx.resolve_all(&mut out, &KeyExclusions::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].key_with_collection(), b"TX:Name");
        tx.remove(b"nAmE");
        assert_eq!(tx.get(b"Name"), None);
        tx.set(b"", b"empty key");
        assert_eq!(tx.get(b""), Some(&b"empty key"[..]));
    }

    /// The whole collection and a regular expression visit the variables
    /// in the order of their names, whatever order they were set in and
    /// however they were written.
    #[test]
    fn visited_in_the_order_of_the_names() {
        let mut tx = TxVariables::default();
        for name in [&b"score"[..], b"Beta", b"alpha", b"0", b"SCORE", b"gamma"] {
            tx.set(name, name);
        }
        tx.remove(b"GAMMA");
        let names = |out: Vec<VariableValue>| {
            out.iter().map(|v| String::from_utf8_lossy(v.key_with_collection()).into_owned()).collect::<Vec<_>>()
        };
        let mut all = Vec::new();
        tx.resolve_all(&mut all, &KeyExclusions::default());
        assert_eq!(names(all), ["TX:0", "TX:alpha", "TX:Beta", "TX:score"]);
        assert_eq!(tx.get(b"Score"), Some(&b"SCORE"[..]));
        let mut some = Vec::new();
        tx.resolve_regex(&Regex::new("(?i)^[ab]").unwrap(), &mut some, &KeyExclusions::default());
        assert_eq!(names(some), ["TX:alpha", "TX:Beta"]);
    }
}
