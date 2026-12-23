//! A transformation written in Lua (`t:lua:script.lua`).
//!
//! The script defines `main(value)`, which returns the new value, or
//! nothing when the value stays as it is:
//!
//! ```lua
//! function main(value)
//!     return (value:gsub("%s+", " "))
//! end
//! ```
//!
//! A transformation is a function of the value alone, so a script has no
//! `m` table and its Lua state is not made for every call, unlike the one
//! of `SecRuleScript`: each thread keeps one state per script, made when
//! the thread first runs it. What a script keeps in globals is therefore
//! there for the later calls of the same thread only; a script must not
//! count on it.

use std::cell::RefCell;
use std::sync::{Arc, Weak};

use mlua::chunk::ChunkMode;
use mlua::{Function, Value};

use super::Lua;
use super::lauxlib::mlua_error_text;

/// A transformation script, compiled.
#[derive(Debug, Clone)]
pub struct LuaTransformation(Arc<Lua>);

/// A script in the Lua state of this thread.
struct Running {
    script: Weak<Lua>,
    main: Function,
    // After `main`, which is dropped first.
    lua: mlua::Lua,
}

thread_local! {
    /// The scripts this thread ran, each in its state. The ones of rules
    /// that are gone leave when a script is added.
    static RUNNING: RefCell<Vec<Running>> = const { RefCell::new(Vec::new()) };
}

impl LuaTransformation {
    /// Compiles `script`, a `.lua` file, and runs it once to see that it
    /// defines `main`.
    pub fn load(script: &str) -> Result<Self, String> {
        let script = Lua::from_script(script)?;
        start(&script)?;
        Ok(LuaTransformation(Arc::new(script)))
    }

    /// Gives `value` to `main` and replaces it with what `main` returns.
    /// On an error (the script raised one, or returned something that is
    /// not a string) the value stays as it is and the error is returned.
    pub fn apply(&self, value: &mut Vec<u8>) -> Result<(), String> {
        RUNNING
            .with_borrow_mut(|running| {
                let script = Arc::as_ptr(&self.0);
                let at = match running.iter().position(|r| Weak::as_ptr(&r.script) == script) {
                    Some(at) => at,
                    None => {
                        running.retain(|r| r.script.strong_count() > 0);
                        let (lua, main) = start(&self.0)?;
                        running.push(Running { script: Arc::downgrade(&self.0), main, lua });
                        running.len() - 1
                    }
                };
                let Running { main, lua, .. } = &running[at];
                let argument = lua.create_string(&*value).map_err(|e| mlua_error_text(&e))?;
                match main.call::<Value>(argument).map_err(|e| mlua_error_text(&e))? {
                    Value::Nil => {}
                    Value::String(result) => {
                        value.clear();
                        value.extend_from_slice(&result.as_bytes());
                    }
                    other => {
                        return Err(format!("main returned a {} (a string, or nil, is expected)", other.type_name()));
                    }
                }
                Ok(())
            })
            .map_err(|e| format!("{}: {}", self.0.name(), e))
    }
}

/// A Lua state in which `script` ran, and its `main`.
fn start(script: &Lua) -> Result<(mlua::Lua, Function), String> {
    let lua = modsecurity_native::lua::new_state();
    let main = (|| {
        let chunk = lua.load(script.blob.as_slice()).set_name(script.name()).set_mode(ChunkMode::Binary);
        chunk.exec()?;
        lua.globals().get::<Value>("main")
    })()
    .map_err(|e| mlua_error_text(&e))?;
    match main {
        Value::Function(main) => Ok((lua, main)),
        _ => Err("the script does not define the function `main`".to_string()),
    }
}
