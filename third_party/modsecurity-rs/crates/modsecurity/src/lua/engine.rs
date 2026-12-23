//! Compiling a script once and running it in a fresh Lua state.

use mlua::chunk::ChunkMode;
use mlua::{Function, IntoLuaMulti, MultiValue, Table, Value};
use std::cell::{Ref, RefCell, RefMut};

use super::api::{getvar, getvars, log, setvar};
use super::lauxlib::{lossy, lua_tolstring, mlua_error_text};
use crate::transaction::Transaction;
use crate::utils::string::to_hex_if_needed;
use crate::utils::system::io_reason;

// The `m.*` callbacks share the transaction (the `&mut` the engine
// passed in) through a `RefCell`. Borrow it only for the engine's reads
// and writes, never across a Lua API call: an allocation can run a
// finalizer that calls `m.*` again.
pub(super) struct ScriptTransaction<'scope, 'rules>(RefCell<&'scope mut Transaction<'rules>>);

impl<'scope, 'rules> ScriptTransaction<'scope, 'rules> {
    pub(super) fn borrow(&self) -> Ref<'_, Transaction<'rules>> {
        Ref::map(self.0.borrow(), |t| &**t)
    }

    pub(super) fn borrow_mut(&self) -> RefMut<'_, Transaction<'rules>> {
        RefMut::map(self.0.borrow_mut(), |t| &mut **t)
    }
}

/// The debug log of the transaction.
impl crate::DebugSink for ScriptTransaction<'_, '_> {
    fn debug_enabled(&self, level: u8) -> bool {
        self.borrow().debug_enabled(level)
    }

    fn debug(&self, level: u8, message: &str) {
        self.borrow().debug(level, message);
    }
}

/// Wraps the Rust implementation of an `m.*` function (which returns
/// `true, results...` or `false, message`) so that its errors are raised
/// as plain strings, like `luaL_error` does.
const WRAPPER: &str = r#"
local error = error
local function check(ok, ...)
  if not ok then
error((...), 0)
  end
  return ...
end
return function(impl)
  return function(...)
return check(impl(...))
  end
end
"#;

/// A compiled Lua script.
#[derive(Debug)]
pub struct Lua {
    /// The script as Lua bytecode.
    pub(super) blob: Vec<u8>,
    /// The file of the script.
    script_name: String,
}

impl Lua {
    /// Compiles the file `script` (`luaL_loadfile`) and keeps its
    /// bytecode (`lua_dump`).
    pub fn compile(script: &str) -> Result<Self, String> {
        let lua = modsecurity_native::lua::new_state();
        let compiled =
            load_file(&lua, script).map_err(|error| format!("Failed to compile script '{}': {}.", script, error))?;
        Ok(Lua { blob: compiled.dump(false), script_name: script.to_string() })
    }

    /// The file of the script.
    pub fn name(&self) -> &str {
        &self.script_name
    }

    /// Runs the script and calls its `main`, with `argument` when there
    /// is one. Returns whether `main` returned a non empty string (or
    /// number); `false` on errors.
    pub fn run(&self, t: &mut Transaction<'_>, argument: Option<&[u8]>) -> bool {
        let lua = modsecurity_native::lua::new_state();
        match self.run_in(&lua, t, argument) {
            Ok(ret) => ret,
            Err(e) => {
                // Failures of the Lua API itself (e.g. out of memory).
                crate::ms_dbg!(t, 2, "Failed to execute lua script: {} - {}", self.script_name, mlua_error_text(&e));
                false
            }
        }
    }

    /// The chunk of the script; the error is what the debug log says.
    fn load(&self, lua: &mlua::Lua) -> Result<Function, String> {
        let chunk = lua.load(self.blob.as_slice()).set_name(self.script_name.as_str()).set_mode(ChunkMode::Binary);
        chunk.into_function().map_err(|e| {
            let what = match &e {
                mlua::Error::SyntaxError { .. } => "Syntax error. ".to_string(),
                mlua::Error::MemoryError(_) => "Memory error. ".to_string(),
                _ => format!("Failed to execute lua script: {}. ", self.script_name),
            };
            what + &mlua_error_text(&e)
        })
    }

    fn run_in(&self, lua: &mlua::Lua, t: &mut Transaction<'_>, argument: Option<&[u8]>) -> mlua::Result<bool> {
        let t = &ScriptTransaction(RefCell::new(t));
        lua.scope(|scope| {
            let globals = lua.globals();

            // luaL_newmetatable(L, "luaL_msc"): the metatable stays on
            // the C stack and later becomes the `modsec` global.
            let msc: Table = lua.create_table()?;
            msc.set("__name", "luaL_msc")?;
            lua.set_named_registry_value("luaL_msc", &msc)?;

            globals.set("m", functions(lua, scope, t)?)?;

            // Lua's own pcall keeps the error object as is.
            let pcall: Function = globals.get("pcall")?;

            let chunk = match self.load(lua) {
                Ok(chunk) => chunk,
                Err(message) => {
                    crate::ms_dbg!(t, 2, "{}", message);
                    return Ok(false);
                }
            };

            // What `pcall` returns first: whether the call succeeded.
            let succeeded = |res: &mut dyn Iterator<Item = Value>| matches!(res.next(), Some(Value::Boolean(true)));
            // Logs a failed call of `stage`, with the error `pcall` returned.
            let failed = |stage: &str, error: Option<Value>| {
                let mut e = format!("Failed to execute lua script: {} ({})", self.script_name, stage);
                if let Some(luaerr) = lua_tolstring(lua, error.unwrap_or(Value::Nil)) {
                    e.push_str(" - ");
                    e.push_str(&lossy(&luaerr));
                }
                crate::ms_dbg!(t, 2, "{}", e);
            };

            let mut res = pcall.call::<MultiValue>(chunk)?.into_iter();
            if !succeeded(&mut res) {
                failed("before main", res.next());
                return Ok(false);
            }

            // lua_setglobal(L, "modsec") pops what is left on the stack:
            // the "luaL_msc" metatable.
            globals.set("modsec", msc)?;

            let main: Value = globals.get("main")?;

            crate::ms_dbg!(t, 9, "{}", lossy(argument.unwrap_or_default()));

            let mut args = MultiValue::new();
            args.push_back(main);
            if let Some(argument) = argument {
                args.push_back(Value::String(lua.create_string(argument)?));
            }
            let mut res = pcall.call::<MultiValue>(args)?.into_iter();
            if !succeeded(&mut res) {
                failed("main", res.next());
                return Ok(false);
            }

            // One result, as lua_pcall(L, nargs, 1, 0) asks for; with its
            // length: a string that starts with a NUL byte is not empty.
            let lua_ret = lua_tolstring(lua, res.next().unwrap_or(Value::Nil)).unwrap_or_default();

            crate::ms_dbg!(t, 9, "Returning from lua script: {}", to_hex_if_needed(&lua_ret, false));

            Ok(!lua_ret.is_empty())
        })
    }
}

/// The `m` table: the functions of a script, for the transaction `t`.
///
/// Their errors (bad arguments) are raised as strings, as luaL_error raises
/// them. Errors returned by mlua callbacks are userdata, so each function is
/// wrapped in a small Lua function that re-raises them as strings (see
/// `arg_error` for how the message is built).
fn functions<'scope, 'env>(
    lua: &mlua::Lua,
    scope: &'scope mlua::Scope<'scope, 'env>,
    t: &'env ScriptTransaction<'_, '_>,
) -> mlua::Result<Table> {
    let m = lua.create_table()?;
    let wrap: Function = lua.load(WRAPPER).set_name("=m").eval()?;
    macro_rules! register {
        ($name:literal, $f:ident) => {{
            let imp = scope.create_function(|lua, args: MultiValue| {
                match $f(lua, t, args).and_then(|r| r.into_lua_multi(lua)) {
                    Ok(mut v) => {
                        v.push_front(Value::Boolean(true));
                        Ok(v)
                    }
                    Err(e) => Ok(MultiValue::from_iter([
                        Value::Boolean(false),
                        Value::String(lua.create_string(mlua_error_text(&e))?),
                    ])),
                }
            })?;
            m.set($name, wrap.call::<Function>(imp)?)?;
        }};
    }
    register!("log", log);
    register!("getvar", getvar);
    register!("getvars", getvars);
    register!("setvar", setvar);
    Ok(m)
}

/// `luaL_loadfile`: reads `script`, skipping a UTF-8 BOM and a first
/// line starting with `#`, and compiles it (text or binary). The error
/// is the Lua error message.
fn load_file(lua: &mlua::Lua, script: &str) -> Result<Function, String> {
    use std::io::Read;
    let errfile = |what: &str, e: std::io::Error| format!("cannot {} {}: {}", what, script, io_reason(&e));
    let mut f = std::fs::File::open(script).map_err(|e| errfile("open", e))?;
    let mut data = Vec::new();
    f.read_to_end(&mut data).map_err(|e| errfile("read", e))?;

    // A UTF-8 BOM and a first line starting with `#` are skipped, as
    // `skipcomment` of Lua's `lauxlib.c` does.
    let mut start = if data.starts_with(b"\xEF\xBB\xBF") { 3 } else { 0 };
    let mut skipped = false;
    if data.get(start) == Some(&b'#') {
        start = match data[start..].iter().position(|&c| c == b'\n') {
            Some(p) => start + p + 1,
            None => data.len(),
        };
        skipped = true;
    }
    let (code, mode) = if data.get(start) == Some(&0x1b) {
        // Binary file: the newline is not added.
        (data[start..].to_vec(), ChunkMode::Binary)
    } else {
        let mut code = Vec::with_capacity(data.len() - start + 1);
        if skipped {
            // A newline in place of the skipped line keeps the line
            // numbers right.
            code.push(b'\n');
        }
        code.extend_from_slice(&data[start..]);
        (code, ChunkMode::Text)
    };

    lua.load(code).set_name(format!("@{}", script)).set_mode(mode).into_function().map_err(|e| mlua_error_text(&e))
}
