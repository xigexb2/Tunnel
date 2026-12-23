//! The variables a script reads by name (`m.getvar`, `m.getvars`). The
//! lookup is Lua's own: it differs from the one of SecLang targets (see
//! the test in `variables::table`).

use crate::collection::Persistent;
use crate::transaction::Transaction;
use crate::variables::single::SingleVariable;
use crate::variables::table::{self, Multi};
use crate::variables::variable_value::VariableValue;

/// No variable has the name given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VariableNotFound;

/// `name` split at its first `.` or `:`: the collection and, when there is
/// one, the key.
fn split(name: &str) -> (&str, Option<&str>) {
    match name.find('.').or_else(|| name.find(':')) {
        Some(at) => (&name[..at], Some(&name[at + 1..])),
        None => (name, None),
    }
}

/// The multi valued variable `collection`: `whole` is the name as given,
/// key included (see [`Multi::lua_whole_name`]).
fn multi(collection: &str, whole: &str) -> Option<&'static Multi> {
    table::MULTI.iter().find(|v| v.token.eq_ignore_ascii_case(if v.lua_whole_name { whole } else { collection }))
}

/// The single valued variable `name`, among the ones Lua knows.
fn single<'t>(t: &'t Transaction<'_>, name: &str) -> Option<&'t SingleVariable> {
    let v = table::SINGLE.iter().find(|v| v.lua && v.token.eq_ignore_ascii_case(name))?;
    Some((v.get)(&t.vars))
}

/// The value of `key` in the collection `collection` (TX or a persistent
/// one); `None` when there is no such collection.
fn collection_value(t: &Transaction<'_>, collection: &str, key: &[u8]) -> Option<Option<Vec<u8>>> {
    if collection.eq_ignore_ascii_case("TX") {
        return Some(t.collections.tx.get(key).map(<[u8]>::to_vec));
    }
    let persistent = Persistent::parse(collection.as_bytes())?;
    let app = t.rules.properties.web_app_id();
    Some(t.stored(t.collections.persistent(persistent).get(key, app)))
}

/// The first value of the variable `name` (empty when it has none), for
/// `m.getvar`.
pub(crate) fn first_value(t: &Transaction<'_>, name: &str) -> Result<Vec<u8>, VariableNotFound> {
    let (collection, key) = split(name);
    let value = match key {
        // Without a key, RESOURCE is the single variable `setrsc` sets, not
        // the persistent collection.
        None => match single(t, name) {
            Some(variable) => variable.resolve_first(),
            None => collection_value(t, name, b"").ok_or(VariableNotFound)?,
        },
        // With a key, only the multi valued variables and the collections
        // are looked up (the `*_NAMES` variables are not found).
        Some(key) => match multi(collection, name) {
            Some(variable) => (variable.get)(&t.vars).resolve_first(key.as_bytes()),
            None => collection_value(t, collection, key.as_bytes()).ok_or(VariableNotFound)?,
        },
    };
    Ok(value.unwrap_or_default())
}

/// Every value of the variable `name`, for `m.getvars`.
pub(crate) fn values(t: &Transaction<'_>, name: &str) -> Result<Vec<VariableValue>, VariableNotFound> {
    let (collection, key) = split(name);
    let mut values = Vec::new();
    if let Some(variable) = multi(collection, name) {
        let variable = (variable.get)(&t.vars);
        match key {
            None => variable.resolve(&mut values),
            Some(key) => variable.resolve_key(key.as_bytes(), &mut values),
        }
    } else if let Some(of) = table::names_of(|names| names.eq_ignore_ascii_case(collection)) {
        let names = (of.get)(&t.vars).names();
        match key {
            None => names.resolve(&mut values),
            Some(key) => names.resolve_key(key.as_bytes(), &mut values),
        }
    } else if key.is_some() {
        return Err(VariableNotFound);
    } else {
        single(t, name).ok_or(VariableNotFound)?.evaluate_into(&mut values);
    }
    Ok(values)
}
