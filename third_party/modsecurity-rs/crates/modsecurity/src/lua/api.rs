//! The `m` table of a script: `m.log`, `m.getvar`, `m.getvars` and
//! `m.setvar`.

use mlua::{MultiValue, Table, Value};

use super::engine::ScriptTransaction;
use super::lauxlib::{check_lstring, check_number, check_string, lossy, lua_type};
use super::lookup;
use crate::actions::transformation::Transformation;
use crate::utils::string::to_hex_if_needed;

/// `m.log(level, text)`: writes `text` to the debug log at `level`.
pub(super) fn log(lua: &mlua::Lua, t: &ScriptTransaction<'_, '_>, args: MultiValue) -> mlua::Result<()> {
    // A level out of the range of a `u8` is the nearest bound.
    let level = check_number(lua, args.front(), 1)? as u8;
    let text = check_string(lua, args.get(1), 2)?;
    crate::ms_dbg!(t, level, "{}", lossy(&text));
    Ok(())
}

/// `m.getvar(name [, transformations])`: the first value of a
/// variable, transformed.
pub(super) fn getvar(lua: &mlua::Lua, t: &ScriptTransaction<'_, '_>, args: MultiValue) -> mlua::Result<MultiValue> {
    let varname = check_string(lua, args.front(), 1)?;

    let mut var = match lookup::first_value(&t.borrow(), &lossy(&varname)) {
        Ok(v) => v,
        Err(_) => {
            crate::ms_dbg!(t, 2, "Lua: m.getvar(): unknown variable: {}.", to_hex_if_needed(&varname, false));
            return Ok(MultiValue::from_iter([Value::Nil]));
        }
    };
    for transformation in transformations(lua, t, "m.getvar", args.get(1))? {
        transformation.transform(&mut var, Some(&t.borrow()));
    }

    // A variable without a value, or with an empty one, is nil: one
    // result, so that `tonumber(m.getvar(...))` is nil and not an error
    // that ends the script without a match.
    if var.is_empty() {
        return Ok(MultiValue::from_iter([Value::Nil]));
    }

    Ok(MultiValue::from_iter([Value::String(lua.create_string(&var)?)]))
}

/// `m.getvars(name [, transformations])`: a list of
/// `{ name = ..., value = ... }`, each value transformed.
pub(super) fn getvars(lua: &mlua::Lua, t: &ScriptTransaction<'_, '_>, args: MultiValue) -> mlua::Result<Table> {
    let varname = check_string(lua, args.front(), 1)?;

    let Ok(l) = lookup::values(&t.borrow(), &lossy(&varname)) else {
        crate::ms_dbg!(t, 2, "Lua: m.getvars(): unknown variable: {}.", to_hex_if_needed(&varname, false));
        return lua.create_table();
    };

    let transformations = transformations(lua, t, "m.getvars", args.get(1))?;

    let list = lua.create_table()?;
    for (idx, i) in l.iter().enumerate() {
        let entry = lua.create_table()?;
        entry.set("name", lua.create_string(i.key_with_collection())?)?;
        let mut value = i.value().to_vec();
        for transformation in &transformations {
            transformation.transform(&mut value, Some(&t.borrow()));
        }
        entry.set("value", lua.create_string(&value)?)?;
        list.set(idx + 1, entry)?;
    }
    Ok(list)
}

/// `m.setvar("collection.name", value)`: sets a `TX` or persistent
/// collection variable.
pub(super) fn setvar(lua: &mlua::Lua, t: &ScriptTransaction<'_, '_>, args: MultiValue) -> mlua::Result<()> {
    if args.len() != 2 {
        crate::ms_dbg!(t, 8, "m.setvar: Failed m.setvar function must have 2 arguments");
        // Logged, and the script gets no value and no error.
        return Ok(());
    }
    // A string or a number (`lua_tolstring`), with its length: the value
    // is stored as given, NUL bytes included. Anything else is logged and
    // not raised as a Lua error, as the other mistakes of a call are.
    let (Ok(var_value), Ok(var_name)) = (check_lstring(lua, args.get(1), 2), check_lstring(lua, args.front(), 1))
    else {
        crate::ms_dbg!(t, 8, "m.setvar: Failed m.setvar arguments must be strings");
        return Ok(());
    };
    // Not stored under the name that ends at the NUL byte.
    if var_name.contains(&0) {
        crate::ms_dbg!(
            t,
            8,
            "m.setvar: The variable name contains a NUL byte: {}.",
            to_hex_if_needed(&var_name, false)
        );
        return Ok(());
    }

    let Some(pos) = var_name.iter().position(|&c| c == b'.') else {
        crate::ms_dbg!(t, 8, "m.setvar: Must specify a collection using dot character - ie m.setvar(tx.myvar,mydata)");
        return Ok(());
    };
    let collection = &var_name[..pos];
    let variable_name = &var_name[pos + 1..];

    let mut t = t.borrow_mut();
    if collection.eq_ignore_ascii_case(b"TX") {
        t.collections.tx.set(variable_name, &var_value);
    } else if let Some(collection) = crate::collection::Persistent::parse(collection) {
        let stored =
            t.collections.persistent(collection).set(variable_name, t.rules.properties.web_app_id(), &var_value);
        t.stored(stored);
    } else {
        crate::ms_dbg!(&*t, 8, "m.setvar: Unknown collection: {}.", to_hex_if_needed(collection, false));
    }
    Ok(())
}

/// The transformations that the second argument of `function`
/// (`m.getvar` or `m.getvars`) asks for: a transformation name or a list
/// of them, as the `t:` actions of a rule. `none` drops the ones before
/// it, so the list is what follows the last `none`. A name that is not a
/// transformation's is left out and reported in the debug log.
fn transformations(
    lua: &mlua::Lua,
    t: &ScriptTransaction<'_, '_>,
    function: &str,
    idx: Option<&Value>,
) -> mlua::Result<Vec<Transformation>> {
    let names = match idx {
        // No argument, nil or a userdata (`lua_isnoneornil`,
        // `lua_isuserdata`; mlua errors are userdata too): none.
        None | Some(Value::Nil | Value::LightUserData(_) | Value::UserData(_) | Value::Error(_)) => Vec::new(),
        Some(Value::Table(tbl)) => {
            let mut names = Vec::new();
            for i in 1..=tbl.raw_len() {
                let item: Value = tbl.raw_get(i)?;
                names.push(check_string(lua, Some(&item), -1)?);
            }
            names
        }
        Some(v @ (Value::String(_) | Value::Integer(_) | Value::Number(_))) => vec![check_string(lua, Some(v), 2)?],
        other => {
            // Sic: the message always names the type "userdata" (the
            // name of Lua type 2), whatever was found; the number is
            // the real type.
            crate::ms_dbg!(
                t,
                8,
                "SecRuleScript: Transformation parameter must be a transformation name or array of \
                 transformation names, but found userdata (type {})",
                lua_type(other)
            );
            Vec::new()
        }
    };

    let mut list = Vec::new();
    for name in names {
        match Transformation::named(&lossy(&name)) {
            Some(none) if none.is_none() => list.clear(),
            Some(transformation) => list.push(transformation),
            None => {
                crate::ms_dbg!(
                    t,
                    2,
                    "Lua: {}(): unknown transformation: {}.",
                    function,
                    to_hex_if_needed(&name, false)
                );
            }
        }
    }
    Ok(list)
}
