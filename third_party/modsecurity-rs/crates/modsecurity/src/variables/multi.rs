//! A multi valued transaction variable (e.g. `ARGS`), keyed case
//! insensitively.
//!
//! The entries are kept in the order they were added, which is the order
//! of the request: the whole variable (`ARGS`, `ARGS:/regex/`) is visited
//! first to last. Under one key the most recent value comes first
//! (`ARGS:name`, `%{ARGS.name}`, the header a lookup by name gives): which
//! of two headers of one name counts is not something to change in
//! passing.
//!
//! A key is found by going through the entries: a variable has as many as
//! the request has arguments or headers, and visiting all of them is what
//! most rules do anyway.

use crate::transaction::Transaction;
use crate::variables::variable::{KeyExclusions, Selector};
use crate::variables::variable_origin::VariableOrigin;
use crate::variables::variable_value::VariableValue;

/// An entry: the value and, for a variable with [`Names`] (`ARGS`,
/// `ARGS_GET`, `ARGS_POST`), its key as a value of the names variable,
/// built once here instead of on every resolution of the names.
#[derive(Debug, Clone)]
struct Entry {
    value: VariableValue,
    name: Option<VariableValue>,
}

/// Which variable of an [`Entry`] a resolution returns.
#[derive(Clone, Copy)]
enum Pick {
    Value,
    Name,
}

impl Entry {
    /// The key the value was added under.
    fn key(&self) -> &[u8] {
        self.value.key()
    }

    fn get(&self, pick: Pick) -> &VariableValue {
        match pick {
            Pick::Value => &self.value,
            Pick::Name => self.name.as_ref().expect("a variable with names"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MultiVariable {
    pub name: &'static str,
    /// The entries, in the order they were added.
    entries: Vec<Entry>,
    /// The name of the variable of its keys (`ARGS_NAMES` of `ARGS`), if
    /// it has one.
    names_collection: Option<&'static str>,
}

impl MultiVariable {
    /// An empty variable. It allocates nothing until a value is added:
    /// every transaction creates all of them, and a request fills a few.
    pub fn new(name: &'static str) -> Self {
        MultiVariable { name, entries: Vec::new(), names_collection: None }
    }

    /// A variable whose keys are also the variable `names` (e.g. `ARGS`
    /// and `ARGS_NAMES`), see [`Self::names`].
    pub fn with_names(name: &'static str, names: &'static str) -> Self {
        MultiVariable { names_collection: Some(names), ..Self::new(name) }
    }

    /// The keys as a variable of their own (`ARGS_NAMES` of `ARGS`). Only
    /// a variable made [`Self::with_names`] has them.
    pub fn names(&self) -> Names<'_> {
        assert!(self.names_collection.is_some(), "{} has no names variable", self.name);
        Names { of: self }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg_attr(not(any(test, feature = "openapi")), allow(dead_code))]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn insert(&mut self, value: VariableValue) {
        let name = self.names_collection.as_ref().map(|n| translate(n, &value));
        self.entries.push(Entry { value, name });
    }

    /// Adds a value under `key`; its origin is `len` bytes at `offset`.
    pub fn set_with_len(&mut self, key: &[u8], value: &[u8], offset: usize, len: usize) {
        let mut var = VariableValue::with_collection(self.name.as_bytes(), key, value);
        var.add_origin(VariableOrigin { offset, length: len });
        self.insert(var);
    }

    /// The keys and values in the order they were added.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &VariableValue)> {
        self.entries.iter().map(|e| (e.key(), &e.value))
    }

    /// Adds a value under `key`; its origin is the whole value at
    /// `offset`.
    pub fn set(&mut self, key: &[u8], value: &[u8], offset: usize) {
        let mut var = VariableValue::with_collection(self.name.as_bytes(), key, value);
        var.add_origin(VariableOrigin { offset, length: value.len() });
        self.insert(var);
    }

    /// Appends every value to `values`, in the order they were added (the
    /// first one is the value of a macro such as `%{ARGS}`). A keyed
    /// resolution ([`Self::resolve_key`]) appends the most recent first.
    pub fn resolve(&self, values: &mut Vec<VariableValue>) {
        self.resolve_pick(Pick::Value, values)
    }

    fn resolve_pick(&self, pick: Pick, values: &mut Vec<VariableValue>) {
        values.extend(self.entries.iter().map(|e| e.get(pick).clone()));
    }

    /// Appends the values stored under `key` to `values`, the most recent first.
    pub fn resolve_key(&self, key: &[u8], values: &mut Vec<VariableValue>) {
        self.resolve_key_pick(Pick::Value, key, values)
    }

    fn resolve_key_pick(&self, pick: Pick, key: &[u8], values: &mut Vec<VariableValue>) {
        for e in self.entries.iter().rev().filter(|e| e.key().eq_ignore_ascii_case(key)) {
            values.push(e.get(pick).clone());
        }
    }

    /// The most recent value stored under `key`, if any.
    pub fn resolve_first(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.entries.iter().rev().find(|e| e.key().eq_ignore_ascii_case(key)).map(|e| e.value.value().to_vec())
    }

    /// Appends what `selector` selects to `values`: every value or the values
    /// whose key matches the expression, in the order they were added and
    /// without the keys excluded by `ke`; or the values under a key, the
    /// most recent first.
    pub(crate) fn select(
        &self,
        selector: &Selector,
        ke: &KeyExclusions,
        t: &Transaction<'_>,
        values: &mut Vec<VariableValue>,
    ) {
        self.select_pick(Pick::Value, selector, ke, t, values)
    }

    fn select_pick(
        &self,
        pick: Pick,
        selector: &Selector,
        ke: &KeyExclusions,
        t: &Transaction<'_>,
        values: &mut Vec<VariableValue>,
    ) {
        let regex = match selector {
            Selector::All => None,
            Selector::Regex(regex) => Some(regex),
            Selector::Key(key) => return self.resolve_key_pick(pick, key.as_bytes(), values),
        };
        for e in self.entries.iter() {
            let k = e.key();
            if regex.is_some_and(|regex| !regex.is_match(k)) {
                continue;
            }
            if ke.excludes(k) {
                crate::ms_dbg!(t, 7, "Excluding key: {} from target value.", String::from_utf8_lossy(k));
            } else {
                values.push(e.get(pick).clone());
            }
        }
    }
}

/// The keys of a [`MultiVariable`] as a variable of their own: `ARGS_NAMES`
/// is the keys of `ARGS`. Each value has the key as its key and value, and
/// its origin points at the key. The resolutions are the variable's, with
/// these values.
#[derive(Clone, Copy)]
pub struct Names<'v> {
    of: &'v MultiVariable,
}

impl Names<'_> {
    #[cfg_attr(not(feature = "lua"), allow(dead_code))] // Used by the Lua engine.
    pub fn resolve(&self, values: &mut Vec<VariableValue>) {
        self.of.resolve_pick(Pick::Name, values)
    }

    #[cfg_attr(not(feature = "lua"), allow(dead_code))] // Used by the Lua engine.
    pub fn resolve_key(&self, key: &[u8], values: &mut Vec<VariableValue>) {
        self.of.resolve_key_pick(Pick::Name, key, values)
    }

    /// [`MultiVariable::select`], of the names.
    pub(crate) fn select(
        &self,
        selector: &Selector,
        ke: &KeyExclusions,
        t: &Transaction<'_>,
        values: &mut Vec<VariableValue>,
    ) {
        self.of.select_pick(Pick::Name, selector, ke, t, values)
    }
}

/// The value of the names variable `name` for the value `v`: `v`'s key as
/// key and value, with the origins moved to point at the key.
fn translate(name: &str, v: &VariableValue) -> VariableValue {
    let mut nv = VariableValue::with_collection(name.as_bytes(), v.key(), v.key());
    nv.reserve_origin(v.origin().len());
    for o in v.origin() {
        nv.add_origin(VariableOrigin {
            offset: o.offset.wrapping_sub(v.key().len()).wrapping_sub(1),
            length: v.key().len(),
        });
    }
    nv
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::ModSecurity;
    use crate::test_support::rules;
    use modsecurity_native::regex::Regex;
    use std::sync::Arc;

    /// Each resolution of the names is the variable's resolution with every
    /// value translated.
    #[test]
    fn names_are_the_translated_values() {
        let mut args = MultiVariable::with_names("ARGS", "ARGS_NAMES");
        for (k, v, off) in [(&b"a"[..], &b"1"[..], 3), (b"b", b"22", 0), (b"a", b"333", 9), (b"", b"x", 1)] {
            args.set(k, v, off);
        }
        let names = args.names();
        let (ms, rules) = (ModSecurity::new(), rules());
        let rules = rules.build();
        let t = Transaction::new(&ms, &rules, None);
        let ke = KeyExclusions::default();
        let run = |f: &dyn Fn(&mut Vec<VariableValue>)| {
            let mut values = Vec::new();
            f(&mut values);
            values
        };
        let translated =
            |values: Vec<VariableValue>| values.iter().map(|v| translate("ARGS_NAMES", v)).collect::<Vec<_>>();

        let all = run(&|values| names.resolve(values));
        assert_eq!(all.len(), 4);
        assert!(all.iter().all(|v| v.collection() == b"ARGS_NAMES" && v.key() == v.value()));
        assert_eq!(all, translated(run(&|values| args.resolve(values))));
        for selector in
            [Selector::All, Selector::Key("a".to_string()), Selector::Regex(Arc::new(Regex::new("^a").unwrap()))]
        {
            assert_eq!(
                run(&|values| names.select(&selector, &ke, &t, values)),
                translated(run(&|values| args.select(&selector, &ke, &t, values)))
            );
        }
    }

    /// The resolutions append: what `values` held stays first, then the values
    /// in the order they were added (a keyed resolution: the most recent
    /// first).
    #[test]
    fn resolutions_append_in_the_order_of_the_request() {
        let mut args = MultiVariable::new("ARGS");
        for (k, v) in [(&b"a"[..], &b"1"[..]), (b"b", b"2"), (b"a", b"3")] {
            args.set(k, v, 0);
        }
        let in_order: Vec<_> = args.iter().map(|(_, v)| v.clone()).collect();
        let values: Vec<_> = in_order.iter().map(|v| v.value().to_vec()).collect();
        assert_eq!(values, [b"1", b"2", b"3"]);
        let a_latest_first: Vec<_> = in_order.iter().rev().filter(|v| v.key() == b"a").cloned().collect();
        let existing = VariableValue::new(b"existing", b"x");
        let (ms, rules) = (ModSecurity::new(), rules());
        let rules = rules.build();
        let t = Transaction::new(&ms, &rules, None);
        let ke = KeyExclusions::default();
        let check = |resolve: &dyn Fn(&mut Vec<VariableValue>)| {
            let mut values = vec![existing.clone()];
            resolve(&mut values);
            assert_eq!(values[0], existing);
            assert!(values[1..].iter().eq(in_order.iter()));
        };
        check(&|values| args.resolve(values));
        check(&|values| args.select(&Selector::All, &ke, &t, values));
        check(&|values| args.select(&Selector::Regex(Arc::new(Regex::new(".").unwrap())), &ke, &t, values));
        let mut values = vec![existing.clone()];
        args.resolve_key(b"A", &mut values);
        assert_eq!(values[0], existing);
        assert_eq!(values[1..], a_latest_first[..]);
        assert_eq!(a_latest_first.len(), 2);
        assert_eq!(args.resolve_first(b"A"), Some(b"3".to_vec()));
    }

    #[test]
    #[should_panic(expected = "FILES has no names variable")]
    fn only_a_variable_with_names_has_them() {
        MultiVariable::new("FILES").names();
    }
}
