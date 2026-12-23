//! `exec:/path/to/script.lua` — runs a Lua script when the rule matches.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::lua::Lua;
use crate::utils::system::find_resource;

#[derive(Debug)]
pub struct Exec {
    script: Lua,
}

impl Exec {
    /// Finds and loads the script named by the payload.
    pub fn new(payload: &str) -> Result<Self, String> {
        Self::new_with_config(payload, "")
    }

    /// 按规则文件所在目录解析相对脚本路径。
    pub fn new_with_config(payload: &str, config: &str) -> Result<Self, String> {
        let lookup = find_resource(payload, config);
        let Some(script) = lookup.path else {
            return Err(format!("exec: Script not found: {}", lookup.looked_at));
        };
        let script = Lua::from_script(&script).map_err(|e| format!("exec: {}", e))?;
        Ok(Exec { script })
    }
}

impl Action for Exec {
    fn name(&self) -> &'static str {
        "exec"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 8, "Running script... {}", self.script.name());
        let (t, _) = cx.engine();
        self.script.run(t, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_not_found() {
        let err = Exec::new("/nonexistent/msrs-script.lua").unwrap_err();
        assert!(err.starts_with("exec: Script not found: Looking at: '/nonexistent/msrs-script.lua'"), "{}", err);
    }
}
